// phase_ebpf.ph - Pure-Phase Zero-Unsafe RFC 9669 eBPF Static Verifier & 64-bit VM
// Implements:
//   - Full RFC 9669 64-bit instruction decoder & VM:
//     * 8-byte basic instructions + 16-byte LD_IMM64, r0..r10 (read-only r10), 512 B stack
//     * ALU64 / ALU32: ADD, SUB, MUL, DIV, SDIV, MOD, SMOD, OR, AND, LSH, RSH, ARSH,
//       NEG, XOR, MOV, MOVSX (8/16/32), END_LE / END_BE / BSWAP (16/32/64-bit)
//     * JMP / JMP32: JA, JA32, JEQ, JNE, JGT, JGE, JLT, JLE, JSGT, JSGE, JSLT, JSLE,
//       JSET, CALL (safe built-in helpers: 1=map_lookup_elem, 12=tail_call, 28=csum_diff), EXIT
//     * LDX / LDXSX / STX / ST: B/H/W/DW against CTX (xdp_md), STACK, PACKET, MAP_VALUE
//   - Abstract-interpretation static verifier (rejects unsafe bytecode BEFORE running):
//     * Structural decode, opcode/register (<=10), read-only r10, LD_IMM64 slot checks
//     * 3-color DFS CFG DAG check (back-edge/unbounded-loop & unreachable-insn rejection)
//     * Path-sensitive register types (NOT_INIT, SCALAR [umin,umax]/[smin,smax], PTR_TO_CTX,
//       PTR_TO_PACKET with proven range & provenance id, PTR_TO_PACKET_END, PTR_TO_STACK,
//       CONST_PTR_TO_MAP, PTR_TO_MAP_VALUE, PTR_TO_MAP_VALUE_OR_NULL)
//     * Byte-granular 512 B stack init & aligned 8 B pointer spill/reload tracking
//     * Rejects uninit reg/stack reads, OOB stack, unchecked packet access, NULL map deref,
//       static div/mod by zero, unmasked shifts >=64/>=32, bad helpers, uninit/ptr-leak r0 EXIT
//   - 6 verified XDP packet filters + 21 unsafe verifier negative controls + 38-case selftest
//   - Matched 1c & 15c (par for) XDP packet-filtering benchmark (Mpps + canonical digest)
//
// Zero external dependencies. Zero unsafe. Pure ASCII source.
//
// Still leans on:
//   - phasec compiler + clang native ARM64 linker + minimal phase_rt runtime
//   - macOS libSystem POSIX syscalls (open, lseek, read, close, getenv, strlen)

use std::env::env_is_nonempty;
use std::fs::{open_ro, lseek_fd, seek_set, seek_end, read_fd_range, close_fd};

// ============================================================================
// Constants: RFC 9669 ISA, Verifier Types, Memory Segments, XDP Actions & Errors
// ============================================================================

const U64_MAX: u64 = 18446744073709551615u64
const SIGN64: u64 = 9223372036854775808u64
const I64_MAX_U: u64 = 9223372036854775807u64
const I64_MAX_I: i64 = 9223372036854775807i64
const I64_MIN_M1: i64 = -9223372036854775807i64
const U32_MASK: u64 = 4294967295u64
const SIGN32: u64 = 2147483648u64

// Instruction classes (op & 0x07)
const CLS_LD: u8 = 0u8
const CLS_LDX: u8 = 1u8
const CLS_ST: u8 = 2u8
const CLS_STX: u8 = 3u8
const CLS_ALU: u8 = 4u8
const CLS_JMP: u8 = 5u8
const CLS_JMP32: u8 = 6u8
const CLS_ALU64: u8 = 7u8

// Source operand bit (op & 0x08)
const SRC_K: u8 = 0u8
const SRC_X: u8 = 8u8

// Memory sizes (op & 0x18)
const SZ_W: u8 = 0u8
const SZ_H: u8 = 8u8
const SZ_B: u8 = 16u8
const SZ_DW: u8 = 24u8

// Memory modes (op & 0xe0)
const MODE_IMM: u8 = 0u8
const MODE_MEM: u8 = 96u8
const MODE_MEMSX: u8 = 128u8

// Specific memory opcodes
const OP_LD_IMM64: u8 = 24u8   // 0x18
const OP_LDXW: u8 = 97u8       // 0x61
const OP_LDXH: u8 = 105u8      // 0x69
const OP_LDXB: u8 = 113u8      // 0x71
const OP_LDXDW: u8 = 121u8     // 0x79
const OP_LDXSW: u8 = 129u8     // 0x81
const OP_LDXSH: u8 = 137u8     // 0x89
const OP_LDXSB: u8 = 145u8     // 0x91
const OP_STW: u8 = 98u8        // 0x62
const OP_STH: u8 = 106u8       // 0x6a
const OP_STB: u8 = 114u8       // 0x72
const OP_STDW: u8 = 122u8      // 0x7a
const OP_STXW: u8 = 99u8       // 0x63
const OP_STXH: u8 = 107u8      // 0x6b
const OP_STXB: u8 = 115u8      // 0x73
const OP_STXDW: u8 = 123u8     // 0x7b

// ALU operations (op & 0xf0)
const ALU_ADD: u8 = 0u8
const ALU_SUB: u8 = 16u8
const ALU_MUL: u8 = 32u8
const ALU_DIV: u8 = 48u8
const ALU_OR: u8 = 64u8
const ALU_AND: u8 = 80u8
const ALU_LSH: u8 = 96u8
const ALU_RSH: u8 = 112u8
const ALU_NEG: u8 = 128u8
const ALU_MOD: u8 = 144u8
const ALU_XOR: u8 = 160u8
const ALU_MOV: u8 = 176u8
const ALU_ARSH: u8 = 192u8
const ALU_END: u8 = 208u8

// JMP operations (op & 0xf0)
const JMP_JA: u8 = 0u8
const JMP_JEQ: u8 = 16u8
const JMP_JGT: u8 = 32u8
const JMP_JGE: u8 = 48u8
const JMP_JSET: u8 = 64u8
const JMP_JNE: u8 = 80u8
const JMP_JSGT: u8 = 96u8
const JMP_JSGE: u8 = 112u8
const JMP_CALL: u8 = 128u8
const JMP_EXIT: u8 = 144u8
const JMP_JLT: u8 = 160u8
const JMP_JLE: u8 = 176u8
const JMP_JSLT: u8 = 192u8
const JMP_JSLE: u8 = 208u8

// Built-in safe helper IDs (standard Linux eBPF helper numbers)
const HELPER_MAP_LOOKUP_ELEM: i32 = 1i32
const HELPER_TAIL_CALL: i32 = 12i32
const HELPER_CSUM_DIFF: i32 = 28i32

// XDP return actions
const XDP_ABORTED: u64 = 0u64
const XDP_DROP: u64 = 1u64
const XDP_PASS: u64 = 2u64
const XDP_TX: u64 = 3u64
const XDP_REDIRECT: u64 = 4u64

// VM virtual address space segments (high 16 bits)
const SEG_SHIFT: u64 = 48u64
const SEG_OFF_MASK: u64 = 281474976710655u64  // (1 << 48) - 1
const SEG_CTX_ID: u64 = 1u64
const SEG_STACK_ID: u64 = 2u64
const SEG_PKT_ID: u64 = 3u64
const SEG_MAP_ID: u64 = 4u64
const SEG_CTX_BASE: u64 = 281474976710656u64    // 1 << 48
const SEG_STACK_BASE: u64 = 562949953421312u64  // 2 << 48
const SEG_PKT_BASE: u64 = 844424930131968u64    // 3 << 48
const SEG_MAP_BASE: u64 = 1125899906842624u64   // 4 << 48

// Capacities (strictly checked, fail-closed)
const MAX_INSNS: usize = 4096usize
const MAX_BYTECODE_BYTES: usize = 32768usize
const STACK_SIZE: usize = 512usize
const NUM_REGS: usize = 11usize
const NUM_MAPS: usize = 4usize
const MAP_ENTRIES: usize = 64usize
const MAP_VAL_SIZE: usize = 16usize
const MAP_STRIDE: usize = 1024usize  // MAP_ENTRIES * MAP_VAL_SIZE
const TOTAL_MAP_BYTES: usize = 4096usize
const MAX_PKT_BYTES: usize = 4096usize
const RING_PKTS: usize = 4096usize
const RING_STRIDE: usize = 128usize
const MAX_VERIFIER_STATES: usize = 2048usize
const MAX_VERIFIER_STEPS: usize = 65536usize
const MAX_VM_INSNS: usize = 1000000usize
const NUM_CORPUS_PROGS: usize = 6usize
const NUM_NEG_PROGS: usize = 21usize

// Abstract register types
const REG_NOT_INIT: u8 = 0u8
const REG_SCALAR: u8 = 1u8
const REG_PTR_TO_CTX: u8 = 2u8
const REG_PTR_TO_PACKET: u8 = 3u8
const REG_PTR_TO_PACKET_END: u8 = 4u8
const REG_PTR_TO_STACK: u8 = 5u8
const REG_CONST_PTR_TO_MAP: u8 = 6u8
const REG_PTR_TO_MAP_VALUE: u8 = 7u8
const REG_PTR_TO_MAP_VALUE_OR_NULL: u8 = 8u8

// Abstract stack byte states
const STACK_INVALID: u8 = 0u8
const STACK_MISC: u8 = 1u8
const STACK_SPILL: u8 = 2u8

// Fail-closed error codes
const VERIFY_OK: i32 = 0i32
const ERR_EMPTY_PROG: i32 = -1i32
const ERR_BAD_ALIGN: i32 = -2i32
const ERR_TOO_LARGE: i32 = -3i32
const ERR_INVALID_OPCODE: i32 = -4i32
const ERR_INVALID_REG: i32 = -5i32
const ERR_WRITE_R10: i32 = -6i32
const ERR_BAD_IMM64: i32 = -7i32
const ERR_JUMP_OOB: i32 = -8i32
const ERR_JUMP_MID_IMM64: i32 = -9i32
const ERR_FALLTHROUGH_END: i32 = -10i32
const ERR_UNBOUNDED_LOOP: i32 = -11i32
const ERR_UNREACHABLE_INSN: i32 = -12i32
const ERR_UNINIT_REG: i32 = -13i32
const ERR_UNINIT_STACK_READ: i32 = -14i32
const ERR_STACK_OOB: i32 = -15i32
const ERR_UNCHECKED_PKT_ACCESS: i32 = -16i32
const ERR_CTX_ACCESS: i32 = -17i32
const ERR_NULL_MAP_DEREF: i32 = -18i32
const ERR_MAP_OOB: i32 = -19i32
const ERR_BAD_PTR_ARITH: i32 = -20i32
const ERR_DIV_BY_ZERO: i32 = -21i32
const ERR_INVALID_SHIFT: i32 = -22i32
const ERR_INVALID_HELPER: i32 = -23i32
const ERR_BAD_HELPER_ARG: i32 = -24i32
const ERR_UNINIT_R0_EXIT: i32 = -25i32
const ERR_PTR_LEAK_EXIT: i32 = -26i32
const ERR_COMPLEXITY_LIMIT: i32 = -27i32
const ERR_BAD_FIELD: i32 = -28i32
const ERR_RUNTIME_FAULT: i32 = -29i32

// ============================================================================
// 1. Names, Low-Level I/O, NO_COLOR, Hex, FNV-1a, SplitMix64 & Exact Math
// ============================================================================

fn err_name(rc: i32) -> str {
  if rc == VERIFY_OK { return "OK" }
  if rc == ERR_EMPTY_PROG { return "ERR_EMPTY_PROG" }
  if rc == ERR_BAD_ALIGN { return "ERR_BAD_BYTECODE_ALIGN" }
  if rc == ERR_TOO_LARGE { return "ERR_PROG_TOO_LARGE" }
  if rc == ERR_INVALID_OPCODE { return "ERR_INVALID_OPCODE" }
  if rc == ERR_INVALID_REG { return "ERR_INVALID_REG" }
  if rc == ERR_WRITE_R10 { return "ERR_WRITE_READONLY_R10" }
  if rc == ERR_BAD_IMM64 { return "ERR_MALFORMED_LD_IMM64" }
  if rc == ERR_JUMP_OOB { return "ERR_JUMP_OUT_OF_BOUNDS" }
  if rc == ERR_JUMP_MID_IMM64 { return "ERR_JUMP_INTO_LD_IMM64" }
  if rc == ERR_FALLTHROUGH_END { return "ERR_FALLTHROUGH_PAST_END" }
  if rc == ERR_UNBOUNDED_LOOP { return "ERR_UNBOUNDED_LOOP" }
  if rc == ERR_UNREACHABLE_INSN { return "ERR_UNREACHABLE_INSN" }
  if rc == ERR_UNINIT_REG { return "ERR_UNINIT_REG_READ" }
  if rc == ERR_UNINIT_STACK_READ { return "ERR_UNINIT_STACK_READ" }
  if rc == ERR_STACK_OOB { return "ERR_STACK_OUT_OF_BOUNDS" }
  if rc == ERR_UNCHECKED_PKT_ACCESS { return "ERR_UNCHECKED_PACKET_ACCESS" }
  if rc == ERR_CTX_ACCESS { return "ERR_INVALID_CTX_ACCESS" }
  if rc == ERR_NULL_MAP_DEREF { return "ERR_NULL_MAP_VALUE_DEREF" }
  if rc == ERR_MAP_OOB { return "ERR_MAP_VALUE_OUT_OF_BOUNDS" }
  if rc == ERR_BAD_PTR_ARITH { return "ERR_INVALID_PTR_ARITHMETIC" }
  if rc == ERR_DIV_BY_ZERO { return "ERR_DIV_BY_ZERO" }
  if rc == ERR_INVALID_SHIFT { return "ERR_INVALID_SHIFT_AMOUNT" }
  if rc == ERR_INVALID_HELPER { return "ERR_INVALID_HELPER_ID" }
  if rc == ERR_BAD_HELPER_ARG { return "ERR_INVALID_HELPER_ARG" }
  if rc == ERR_UNINIT_R0_EXIT { return "ERR_UNINIT_R0_AT_EXIT" }
  if rc == ERR_PTR_LEAK_EXIT { return "ERR_POINTER_LEAK_AT_EXIT" }
  if rc == ERR_COMPLEXITY_LIMIT { return "ERR_VERIFIER_COMPLEXITY_LIMIT" }
  if rc == ERR_BAD_FIELD { return "ERR_INVALID_INSN_FIELD" }
  if rc == ERR_RUNTIME_FAULT { return "ERR_RUNTIME_FAULT" }
  "ERR_UNKNOWN"
}

fn xdp_action_name(a: u64) -> str {
  if a == XDP_ABORTED { return "XDP_ABORTED" }
  if a == XDP_DROP { return "XDP_DROP" }
  if a == XDP_PASS { return "XDP_PASS" }
  if a == XDP_TX { return "XDP_TX" }
  if a == XDP_REDIRECT { return "XDP_REDIRECT" }
  "XDP_OTHER"
}

fn corpus_prog_name(id: usize) -> str {
  if id == 0usize { return "xdp_drop_malformed_ipv4" }
  if id == 1usize { return "xdp_allow_tcp443_udp53" }
  if id == 2usize { return "xdp_vlan_l4_filter" }
  if id == 3usize { return "xdp_syn_only" }
  if id == 4usize { return "xdp_csum_helper" }
  if id == 5usize { return "xdp_stack_spill_map" }
  "unknown"
}

fn neg_prog_name(id: usize) -> str {
  if id == 0usize { return "unsafe_uninit_reg_read" }
  if id == 1usize { return "unsafe_write_r10" }
  if id == 2usize { return "unsafe_invalid_reg" }
  if id == 3usize { return "unsafe_invalid_opcode" }
  if id == 4usize { return "unsafe_back_edge_loop" }
  if id == 5usize { return "unsafe_fallthrough_end" }
  if id == 6usize { return "unsafe_jump_oob" }
  if id == 7usize { return "unsafe_unreachable_insn" }
  if id == 8usize { return "unsafe_stack_underflow" }
  if id == 9usize { return "unsafe_stack_overflow" }
  if id == 10usize { return "unsafe_uninit_stack_read" }
  if id == 11usize { return "unsafe_unchecked_pkt_read" }
  if id == 12usize { return "unsafe_partial_pkt_bounds" }
  if id == 13usize { return "unsafe_div_by_zero_imm" }
  if id == 14usize { return "unsafe_div_by_zero_reg" }
  if id == 15usize { return "unsafe_unmasked_shift64" }
  if id == 16usize { return "unsafe_unmasked_shift32" }
  if id == 17usize { return "unsafe_invalid_helper" }
  if id == 18usize { return "unsafe_uninit_r0_exit" }
  if id == 19usize { return "unsafe_null_map_deref" }
  if id == 20usize { return "unsafe_jump_mid_imm64" }
  "unknown"
}

fn wsub64(a: u64, b: u64) -> u64 {
  wrapping_add(a, wrapping_add(b ^ U64_MAX, 1u64))
}

fn wneg64(a: u64) -> u64 {
  wrapping_add(a ^ U64_MAX, 1u64)
}

fn sext8_u64(v: u64) -> u64 {
  let x: u64 = v & 255u64
  if (x & 128u64) != 0u64 { x | 18446744073709551360u64 } else { x }
}

fn sext16_u64(v: u64) -> u64 {
  let x: u64 = v & 65535u64
  if (x & 32768u64) != 0u64 { x | 18446744073709486080u64 } else { x }
}

fn sext32_u64(v: u64) -> u64 {
  let x: u64 = v & U32_MASK
  if (x & SIGN32) != 0u64 { x | 18446744069414584320u64 } else { x }
}

fn sext16_i64(v: u64) -> i64 {
  let x: u64 = v & 65535u64
  if (x & 32768u64) != 0u64 { (x as i64) - 65536i64 } else { x as i64 }
}

fn sext32_i64(v: u64) -> i64 {
  let x: u64 = v & U32_MASK
  if (x & SIGN32) != 0u64 { (x as i64) - 4294967296i64 } else { x as i64 }
}

fn i64_min_val() -> i64 {
  I64_MIN_M1 - 1i64
}

fn u64_to_i64(v: u64) -> i64 {
  if v >= SIGN64 {
    let mag: u64 = wneg64(v)
    if mag == SIGN64 { return i64_min_val() }
    return -(mag as i64)
  }
  v as i64
}

fn i64_to_u64(v: i64) -> u64 {
  if v < 0i64 {
    if v == i64_min_val() { return SIGN64 }
    let mag: u64 = (-v) as u64
    return wneg64(mag)
  }
  v as u64
}

fn slt64(a: u64, b: u64) -> bool {
  (a ^ SIGN64) < (b ^ SIGN64)
}

fn sle64(a: u64, b: u64) -> bool {
  (a ^ SIGN64) <= (b ^ SIGN64)
}

fn slt32(a: u64, b: u64) -> bool {
  ((a & U32_MASK) ^ SIGN32) < ((b & U32_MASK) ^ SIGN32)
}

fn sle32(a: u64, b: u64) -> bool {
  ((a & U32_MASK) ^ SIGN32) <= ((b & U32_MASK) ^ SIGN32)
}

fn arsh64(a: u64, sh: u64) -> u64 {
  let s: u64 = sh & 63u64
  if s == 0u64 { return a }
  let l: u64 = a >> s
  if (a & SIGN64) != 0u64 { l | (U64_MAX << (64u64 - s)) } else { l }
}

fn arsh32(a: u64, sh: u64) -> u64 {
  let v: u64 = a & U32_MASK
  let s: u64 = sh & 31u64
  if s == 0u64 { return v }
  let l: u64 = v >> s
  if (v & SIGN32) != 0u64 { (l | (U32_MASK << (32u64 - s))) & U32_MASK } else { l }
}

fn sdiv64_rfc(a: u64, b: u64) -> u64 {
  if b == 0u64 { return 0u64 }
  if a == SIGN64 && b == U64_MAX { return SIGN64 }
  let na: bool = (a & SIGN64) != 0u64
  let nb: bool = (b & SIGN64) != 0u64
  let ua: u64 = if na { wneg64(a) } else { a }
  let ub: u64 = if nb { wneg64(b) } else { b }
  let q: u64 = ua / ub
  if na != nb { wneg64(q) } else { q }
}

fn smod64_rfc(a: u64, b: u64) -> u64 {
  if b == 0u64 { return a }
  if a == SIGN64 && b == U64_MAX { return 0u64 }
  let na: bool = (a & SIGN64) != 0u64
  let nb: bool = (b & SIGN64) != 0u64
  let ua: u64 = if na { wneg64(a) } else { a }
  let ub: u64 = if nb { wneg64(b) } else { b }
  let r: u64 = ua % ub
  if na { wneg64(r) } else { r }
}

fn sdiv32_rfc(a: u64, b: u64) -> u64 {
  let a32: u64 = a & U32_MASK
  let b32: u64 = b & U32_MASK
  if b32 == 0u64 { return 0u64 }
  if a32 == SIGN32 && b32 == U32_MASK { return SIGN32 }
  let na: bool = (a32 & SIGN32) != 0u64
  let nb: bool = (b32 & SIGN32) != 0u64
  let ua: u64 = if na { wneg64(a32) & U32_MASK } else { a32 }
  let ub: u64 = if nb { wneg64(b32) & U32_MASK } else { b32 }
  let q: u64 = ua / ub
  if na != nb { wneg64(q) & U32_MASK } else { q & U32_MASK }
}

fn smod32_rfc(a: u64, b: u64) -> u64 {
  let a32: u64 = a & U32_MASK
  let b32: u64 = b & U32_MASK
  if b32 == 0u64 { return a32 }
  if a32 == SIGN32 && b32 == U32_MASK { return 0u64 }
  let na: bool = (a32 & SIGN32) != 0u64
  let nb: bool = (b32 & SIGN32) != 0u64
  let ua: u64 = if na { wneg64(a32) & U32_MASK } else { a32 }
  let ub: u64 = if nb { wneg64(b32) & U32_MASK } else { b32 }
  let r: u64 = ua % ub
  if na { wneg64(r) & U32_MASK } else { r & U32_MASK }
}

fn bswap16(v: u64) -> u64 {
  let b0: u64 = v & 255u64
  let b1: u64 = (v >> 8u64) & 255u64
  (b0 << 8u64) | b1
}

fn bswap32(v: u64) -> u64 {
  let b0: u64 = v & 255u64
  let b1: u64 = (v >> 8u64) & 255u64
  let b2: u64 = (v >> 16u64) & 255u64
  let b3: u64 = (v >> 24u64) & 255u64
  (b0 << 24u64) | (b1 << 16u64) | (b2 << 8u64) | b3
}

fn bswap64(v: u64) -> u64 {
  let lo: u64 = bswap32(v)
  let hi: u64 = bswap32(v >> 32u64)
  (lo << 32u64) | hi
}

fn fnv1a_init() -> u64 { 14695981039346656037u64 }

fn fnv1a_u64(h: u64, x: u64) -> u64 {
  let mut r: u64 = h
  r = wrapping_mul(r ^ (x & 255u64), 1099511628211u64)
  r = wrapping_mul(r ^ ((x >> 8u64) & 255u64), 1099511628211u64)
  r = wrapping_mul(r ^ ((x >> 16u64) & 255u64), 1099511628211u64)
  r = wrapping_mul(r ^ ((x >> 24u64) & 255u64), 1099511628211u64)
  r = wrapping_mul(r ^ ((x >> 32u64) & 255u64), 1099511628211u64)
  r = wrapping_mul(r ^ ((x >> 40u64) & 255u64), 1099511628211u64)
  r = wrapping_mul(r ^ ((x >> 48u64) & 255u64), 1099511628211u64)
  r = wrapping_mul(r ^ ((x >> 56u64) & 255u64), 1099511628211u64)
  r
}

fn splitmix64(x: u64) -> u64 {
  let mut z: u64 = wrapping_add(x, 11400714819323198485u64)
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn write_u64_dec(buf: &mut [u8], off: usize, val: u64) -> usize {
  if val == 0u64 {
    if off < buf.len() { buf[off] = 48u8 }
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
    let d: u8 = (48u64 + (v % 10u64)) as u8
    if off + i < buf.len() { buf[off + i] = d }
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

fn stderr_u64(val: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = write_u64_dec(b, 0usize, val)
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

fn read_file_all(path_z: &[u8], out: &mut [u8], cap: usize) -> i64 {
  let mut plen: usize = 0usize
  while plen < path_z.len() && path_z[plen] != 0u8 { plen = plen + 1usize }
  if plen == 0usize || plen == path_z.len() { return -1i64 }
  let fd: i32 = open_ro(&path_z[0usize..plen])
  if fd < 0i32 { return -1i64 }
  let sz: i64 = lseek_fd(fd, 0i64, seek_end())
  if sz < 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
  let s0: i64 = lseek_fd(fd, 0i64, seek_set())
  if s0 < 0i64 { let _c: i32 = close_fd(fd); return -2i64 }
  let need: usize = sz as usize
  if need > cap || need > out.len() { let _c: i32 = close_fd(fd); return -3i64 }
  let mut got: usize = 0usize
  while got < need && need <= out.len() {
    let n: i64 = read_fd_range(fd, &mut out[got..need], need - got)
    if n <= 0i64 { break }
    got = got + (n as usize)
  }
  let _c: i32 = close_fd(fd)
  if got != need { return -4i64 }
  got as i64
}

fn arg_eq(buf: &[u8], len: usize, lit: str) -> bool {
  if len != lit.len() { return false }
  for i in 0usize..len {
    if buf[i] != str_byte(lit, i) { return false }
  }
  true
}

fn parse_u64_ascii(buf: &[u8], off: usize, len: usize) -> i64 {
  if len == 0usize || off + len > buf.len() { return -1i64 }
  let mut v: u64 = 0u64
  for i in 0usize..len {
    let c: u8 = buf[off + i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    let d: u64 = (c - 48u8) as u64
    if v > 922337203685477580u64 || (v == 922337203685477580u64 && d > 7u64) { return -1i64 }
    v = v * 10u64 + d
  }
  v as i64
}

fn hex_nibble(c: u8) -> i32 {
  if c >= 48u8 && c <= 57u8 { return (c - 48u8) as i32 }
  if c >= 65u8 && c <= 70u8 { return (c - 55u8) as i32 }
  if c >= 97u8 && c <= 102u8 { return (c - 87u8) as i32 }
  -1i32
}

fn decode_hex_bytes(src: &[u8], slen: usize, out: &mut [u8], cap: usize) -> i64 {
  if slen == 0usize || (slen & 1usize) != 0usize { return -1i64 }
  let need: usize = slen / 2usize
  if need > cap { return -2i64 }
  for i in 0usize..need {
    let hi: i32 = hex_nibble(src[i * 2usize])
    let lo: i32 = hex_nibble(src[i * 2usize + 1usize])
    if hi < 0i32 || lo < 0i32 { return -3i64 }
    out[i] = ((hi << 4i32) | lo) as u8
  }
  need as i64
}

// ============================================================================
// 2. RFC 9669 Instruction Encoding / Bytecode Decoding Helpers
// ============================================================================

fn emit_insn(buf: &mut [u8], n_ref: &mut [usize], op: u8, dst: u8, src: u8, off: i64, imm: i64) -> ()
requires n_ref.len() >= 1usize
{
  let idx: usize = n_ref[0usize]
  let b: usize = idx * 8usize
  if b + 8usize > buf.len() { return }
  let off_u: u64 = i64_to_u64(off) & 65535u64
  let imm_u: u64 = i64_to_u64(imm) & U32_MASK
  buf[b] = op
  buf[b + 1usize] = (dst & 15u8) | ((src & 15u8) << 4u8)
  buf[b + 2usize] = (off_u & 255u64) as u8
  buf[b + 3usize] = ((off_u >> 8u64) & 255u64) as u8
  buf[b + 4usize] = (imm_u & 255u64) as u8
  buf[b + 5usize] = ((imm_u >> 8u64) & 255u64) as u8
  buf[b + 6usize] = ((imm_u >> 16u64) & 255u64) as u8
  buf[b + 7usize] = ((imm_u >> 24u64) & 255u64) as u8
  n_ref[0usize] = idx + 1usize
}

fn emit_imm64(buf: &mut [u8], n_ref: &mut [usize], dst: u8, src: u8, val: u64) -> ()
requires n_ref.len() >= 1usize
{
  let lo: i64 = sext32_i64(val & U32_MASK)
  let hi: i64 = sext32_i64((val >> 32u64) & U32_MASK)
  emit_insn(buf, n_ref, OP_LD_IMM64, dst, src, 0i64, lo)
  emit_insn(buf, n_ref, 0u8, 0u8, 0u8, 0i64, hi)
}

fn decode_raw_bytecode(raw: &[u8], raw_len: usize, words: &mut [u64]) -> i32 {
  if raw_len == 0usize { return ERR_EMPTY_PROG }
  if (raw_len & 7usize) != 0usize { return ERR_BAD_ALIGN }
  if raw_len > raw.len() { return ERR_TOO_LARGE }
  let n: usize = raw_len / 8usize
  if n > MAX_INSNS || n > words.len() { return ERR_TOO_LARGE }
  for i in 0usize..n {
    let b: usize = i * 8usize
    let lo: u64 = (raw[b] as u64) | ((raw[b + 1usize] as u64) << 8u64) | ((raw[b + 2usize] as u64) << 16u64) | ((raw[b + 3usize] as u64) << 24u64)
    let hi: u64 = (raw[b + 4usize] as u64) | ((raw[b + 5usize] as u64) << 8u64) | ((raw[b + 6usize] as u64) << 16u64) | ((raw[b + 7usize] as u64) << 24u64)
    words[i] = lo | (hi << 32u64)
  }
  n as i32
}

fn mem_size_bytes(op: u8) -> usize {
  let sz: u8 = op & 24u8
  if sz == SZ_B { return 1usize }
  if sz == SZ_H { return 2usize }
  if sz == SZ_W { return 4usize }
  8usize
}

fn insn_writes_dst(op: u8) -> bool {
  let cls: u8 = op & 7u8
  cls == CLS_ALU64 || cls == CLS_ALU || cls == CLS_LDX || op == OP_LD_IMM64
}

// ============================================================================
// 3. Abstract-Interpretation Static Verifier (CFG DAG + Bounds + Stack + Pkt)
// ============================================================================
// Flat state layout in verifier worklist:
//   st_pc[s]: u32
//   For each state s in 0..MAX_VERIFIER_STATES:
//     reg base = s * 11
//     r_type[rb + r]: u8
//     r_id[rb + r]: u32
//     r_off[rb + r]: i64
//     r_range[rb + r]: u64
//     r_umin[rb + r]: u64
//     r_umax[rb + r]: u64
//     r_smin[rb + r]: i64
//     r_smax[rb + r]: i64
//     stack base = s * 512: stk_tag[sb + b]: u8
//     spill base = s * 64:  sp_type, sp_id, sp_off, sp_range (for 8-byte aligned pointer spills)

fn mask_above_u64(v: u64) -> u64 {
  if v == 0u64 { return 0u64 }
  let mut m: u64 = v
  m = m | (m >> 1u64)
  m = m | (m >> 2u64)
  m = m | (m >> 4u64)
  m = m | (m >> 8u64)
  m = m | (m >> 16u64)
  m = m | (m >> 32u64)
  m
}

fn v_set_const(
  r_type: &mut [u8], r_id: &mut [u32], r_off: &mut [i64], r_range: &mut [u64],
  r_umin: &mut [u64], r_umax: &mut [u64], r_smin: &mut [i64], r_smax: &mut [i64],
  idx: usize, val: u64
) -> ()
requires idx < r_type.len()
requires idx < r_id.len()
requires idx < r_off.len()
requires idx < r_range.len()
requires idx < r_umin.len()
requires idx < r_umax.len()
requires idx < r_smin.len()
requires idx < r_smax.len()
{
  r_type[idx] = REG_SCALAR
  r_id[idx] = 0u32
  r_off[idx] = 0i64
  r_range[idx] = 0u64
  r_umin[idx] = val
  r_umax[idx] = val
  let sv: i64 = u64_to_i64(val)
  r_smin[idx] = sv
  r_smax[idx] = sv
}

fn v_set_unknown_scalar(
  r_type: &mut [u8], r_id: &mut [u32], r_off: &mut [i64], r_range: &mut [u64],
  r_umin: &mut [u64], r_umax: &mut [u64], r_smin: &mut [i64], r_smax: &mut [i64],
  idx: usize, is32: bool
) -> ()
requires idx < r_type.len()
requires idx < r_id.len()
requires idx < r_off.len()
requires idx < r_range.len()
requires idx < r_umin.len()
requires idx < r_umax.len()
requires idx < r_smin.len()
requires idx < r_smax.len()
{
  r_type[idx] = REG_SCALAR
  r_id[idx] = 0u32
  r_off[idx] = 0i64
  r_range[idx] = 0u64
  if is32 {
    r_umin[idx] = 0u64
    r_umax[idx] = U32_MASK
    r_smin[idx] = 0i64
    r_smax[idx] = 4294967295i64
  } else {
    r_umin[idx] = 0u64
    r_umax[idx] = U64_MAX
    r_smin[idx] = i64_min_val()
    r_smax[idx] = I64_MAX_I
  }
}

fn v_sync_scalar_bounds(
  r_umin: &mut [u64], r_umax: &mut [u64], r_smin: &mut [i64], r_smax: &mut [i64],
  idx: usize
) -> ()
requires idx < r_umin.len()
requires idx < r_umax.len()
requires idx < r_smin.len()
requires idx < r_smax.len()
{
  if r_umax[idx] <= I64_MAX_U {
    let umin_s: i64 = r_umin[idx] as i64
    let umax_s: i64 = r_umax[idx] as i64
    if r_smin[idx] < umin_s { r_smin[idx] = umin_s }
    if r_smax[idx] > umax_s { r_smax[idx] = umax_s }
  }
  if r_smin[idx] >= 0i64 {
    let smin_u: u64 = r_smin[idx] as u64
    let smax_u: u64 = r_smax[idx] as u64
    if r_umin[idx] < smin_u { r_umin[idx] = smin_u }
    if r_umax[idx] > smax_u { r_umax[idx] = smax_u }
  }
}

fn v_copy_state(
  dst_s: usize, src_s: usize,
  r_type: &mut [u8], r_id: &mut [u32], r_off: &mut [i64], r_range: &mut [u64],
  r_umin: &mut [u64], r_umax: &mut [u64], r_smin: &mut [i64], r_smax: &mut [i64],
  stk_tag: &mut [u8], sp_type: &mut [u8], sp_id: &mut [u32], sp_off: &mut [i64], sp_range: &mut [u64]
) -> ()
requires dst_s < MAX_VERIFIER_STATES
requires src_s < MAX_VERIFIER_STATES
requires r_type.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_id.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_off.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_range.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_umin.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_umax.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_smin.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_smax.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires stk_tag.len() >= MAX_VERIFIER_STATES * STACK_SIZE
requires sp_type.len() >= MAX_VERIFIER_STATES * 64usize
requires sp_id.len() >= MAX_VERIFIER_STATES * 64usize
requires sp_off.len() >= MAX_VERIFIER_STATES * 64usize
requires sp_range.len() >= MAX_VERIFIER_STATES * 64usize
{
  let drb: usize = dst_s * NUM_REGS
  let srb: usize = src_s * NUM_REGS
  for r in 0usize..NUM_REGS {
    r_type[drb + r] = r_type[srb + r]
    r_id[drb + r] = r_id[srb + r]
    r_off[drb + r] = r_off[srb + r]
    r_range[drb + r] = r_range[srb + r]
    r_umin[drb + r] = r_umin[srb + r]
    r_umax[drb + r] = r_umax[srb + r]
    r_smin[drb + r] = r_smin[srb + r]
    r_smax[drb + r] = r_smax[srb + r]
  }
  let dsb: usize = dst_s * STACK_SIZE
  let ssb: usize = src_s * STACK_SIZE
  for b in 0usize..STACK_SIZE {
    stk_tag[dsb + b] = stk_tag[ssb + b]
  }
  let dpb: usize = dst_s * 64usize
  let spb: usize = src_s * 64usize
  for p in 0usize..64usize {
    sp_type[dpb + p] = sp_type[spb + p]
    sp_id[dpb + p] = sp_id[spb + p]
    sp_off[dpb + p] = sp_off[spb + p]
    sp_range[dpb + p] = sp_range[spb + p]
  }
}

fn v_propagate_pkt_range(
  s: usize, pid: u32, new_range: u64,
  r_type: &mut [u8], r_id: &mut [u32], r_range: &mut [u64],
  sp_type: &mut [u8], sp_id: &mut [u32], sp_range: &mut [u64]
) -> ()
requires s < MAX_VERIFIER_STATES
requires r_type.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_id.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_range.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires sp_type.len() >= MAX_VERIFIER_STATES * 64usize
requires sp_id.len() >= MAX_VERIFIER_STATES * 64usize
requires sp_range.len() >= MAX_VERIFIER_STATES * 64usize
{
  if pid == 0u32 { return }
  let rb: usize = s * NUM_REGS
  for r in 0usize..NUM_REGS {
    if r_type[rb + r] == REG_PTR_TO_PACKET && r_id[rb + r] == pid {
      if new_range > r_range[rb + r] { r_range[rb + r] = new_range }
    }
  }
  let pb: usize = s * 64usize
  for p in 0usize..64usize {
    if sp_type[pb + p] == REG_PTR_TO_PACKET && sp_id[pb + p] == pid {
      if new_range > sp_range[pb + p] { sp_range[pb + p] = new_range }
    }
  }
}

fn v_refine_map_null(
  s: usize, mid: u32, is_null: bool,
  r_type: &mut [u8], r_id: &mut [u32], r_off: &mut [i64], r_range: &mut [u64],
  r_umin: &mut [u64], r_umax: &mut [u64], r_smin: &mut [i64], r_smax: &mut [i64],
  sp_type: &mut [u8], sp_id: &mut [u32]
) -> ()
requires s < MAX_VERIFIER_STATES
requires r_type.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_id.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_off.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_range.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_umin.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_umax.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_smin.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires r_smax.len() >= MAX_VERIFIER_STATES * NUM_REGS
requires sp_type.len() >= MAX_VERIFIER_STATES * 64usize
requires sp_id.len() >= MAX_VERIFIER_STATES * 64usize
{
  if mid == 0u32 { return }
  let rb: usize = s * NUM_REGS
  for r in 0usize..NUM_REGS {
    if r_type[rb + r] == REG_PTR_TO_MAP_VALUE_OR_NULL && r_id[rb + r] == mid {
      if is_null {
        let ri: usize = rb + r
        r_type[ri] = REG_SCALAR
        r_id[ri] = 0u32
        r_off[ri] = 0i64
        r_range[ri] = 0u64
        r_umin[ri] = 0u64
        r_umax[ri] = 0u64
        r_smin[ri] = 0i64
        r_smax[ri] = 0i64
      } else {
        r_type[rb + r] = REG_PTR_TO_MAP_VALUE
        r_off[rb + r] = 0i64
        r_range[rb + r] = MAP_VAL_SIZE as u64
      }
    }
  }
  let pb: usize = s * 64usize
  for p in 0usize..64usize {
    if sp_type[pb + p] == REG_PTR_TO_MAP_VALUE_OR_NULL && sp_id[pb + p] == mid {
      if !is_null { sp_type[pb + p] = REG_PTR_TO_MAP_VALUE }
    }
  }
}

// Verify raw RFC 9669 bytecode; outputs words[0..n], out_meta[0]=n_insns,
// out_meta[1]=fail_pc, out_meta[2]=visited_states, out_meta[3]=max_stack_depth.
fn verify_ebpf_bytecode(
  raw: &[u8], raw_len: usize, words: &mut [u64], out_meta: &mut [u64]
) -> i32
requires out_meta.len() >= 4usize
{
  out_meta[0usize] = 0u64
  out_meta[1usize] = 0u64
  out_meta[2usize] = 0u64
  out_meta[3usize] = 0u64

  let n_i: i32 = decode_raw_bytecode(raw, raw_len, words)
  if n_i < 0i32 { return n_i }
  let n: usize = n_i as usize
  out_meta[0usize] = n as u64

  region vr {
    let mut is_imm64_hi = alloc<u8>(n) in vr
    for i in 0usize..n { is_imm64_hi[i] = 0u8 }

    // ------------------------------------------------------------------------
    // Pass 1: Structural & Decode Validation
    // ------------------------------------------------------------------------
    let mut pc: usize = 0usize
    while pc < n {
      let w: u64 = words[pc]
      let op: u8 = (w & 255u64) as u8
      let dst: u8 = ((w >> 8u64) & 15u64) as u8
      let src: u8 = ((w >> 12u64) & 15u64) as u8
      let off: i64 = sext16_i64((w >> 16u64) & 65535u64)
      let imm: i64 = sext32_i64((w >> 32u64) & U32_MASK)

      if dst > 10u8 || src > 10u8 {
        out_meta[1usize] = pc as u64
        return ERR_INVALID_REG
      }

      let cls: u8 = op & 7u8
      let src_bit: u8 = op & 8u8
      let code: u8 = op & 240u8

      if insn_writes_dst(op) && dst == 10u8 {
        out_meta[1usize] = pc as u64
        return ERR_WRITE_R10
      }

      if op == OP_LD_IMM64 {
        if pc + 1usize >= n {
          out_meta[1usize] = pc as u64
          return ERR_BAD_IMM64
        }
        if off != 0i64 || src > 1u8 {
          out_meta[1usize] = pc as u64
          return ERR_BAD_IMM64
        }
        if src == 1u8 && (imm < 0i64 || imm >= (NUM_MAPS as i64)) {
          out_meta[1usize] = pc as u64
          return ERR_BAD_IMM64
        }
        let w2: u64 = words[pc + 1usize]
        if (w2 & U32_MASK) != 0u64 || (src == 1u8 && w2 != 0u64) {
          out_meta[1usize] = (pc + 1usize) as u64
          return ERR_BAD_IMM64
        }
        is_imm64_hi[pc + 1usize] = 1u8
        if pc + 2usize >= n {
          out_meta[1usize] = pc as u64
          return ERR_FALLTHROUGH_END
        }
        pc = pc + 2usize
        continue
      }

      if cls == CLS_LD {
        out_meta[1usize] = pc as u64
        return ERR_INVALID_OPCODE
      } else if cls == CLS_LDX {
        let mode: u8 = op & 224u8
        let sz: u8 = op & 24u8
        if mode != MODE_MEM && !(mode == MODE_MEMSX && sz != SZ_DW) {
          out_meta[1usize] = pc as u64
          return ERR_INVALID_OPCODE
        }
        if imm != 0i64 {
          out_meta[1usize] = pc as u64
          return ERR_BAD_FIELD
        }
      } else if cls == CLS_ST {
        let mode: u8 = op & 224u8
        if mode != MODE_MEM {
          out_meta[1usize] = pc as u64
          return ERR_INVALID_OPCODE
        }
        if src != 0u8 {
          out_meta[1usize] = pc as u64
          return ERR_BAD_FIELD
        }
      } else if cls == CLS_STX {
        let mode: u8 = op & 224u8
        if mode != MODE_MEM {
          out_meta[1usize] = pc as u64
          return ERR_INVALID_OPCODE
        }
        if imm != 0i64 {
          out_meta[1usize] = pc as u64
          return ERR_BAD_FIELD
        }
      } else if cls == CLS_ALU || cls == CLS_ALU64 {
        if code > ALU_END {
          out_meta[1usize] = pc as u64
          return ERR_INVALID_OPCODE
        }
        if code == ALU_NEG {
          if src_bit != SRC_K || src != 0u8 || off != 0i64 || imm != 0i64 {
            out_meta[1usize] = pc as u64
            return ERR_INVALID_OPCODE
          }
        } else if code == ALU_END {
          if cls == CLS_ALU64 && src_bit != SRC_K {
            out_meta[1usize] = pc as u64
            return ERR_INVALID_OPCODE
          }
          if src != 0u8 || off != 0i64 || (imm != 16i64 && imm != 32i64 && imm != 64i64) {
            out_meta[1usize] = pc as u64
            return ERR_BAD_FIELD
          }
        } else {
          if src_bit == SRC_K && src != 0u8 {
            out_meta[1usize] = pc as u64
            return ERR_BAD_FIELD
          }
          if src_bit == SRC_X && imm != 0i64 {
            out_meta[1usize] = pc as u64
            return ERR_BAD_FIELD
          }
          if code == ALU_DIV || code == ALU_MOD {
            if off != 0i64 && off != 1i64 {
              out_meta[1usize] = pc as u64
              return ERR_BAD_FIELD
            }
          } else if code == ALU_MOV && src_bit == SRC_X {
            let valid_sx: bool = if cls == CLS_ALU64 {
              off == 0i64 || off == 8i64 || off == 16i64 || off == 32i64
            } else {
              off == 0i64 || off == 8i64 || off == 16i64
            }
            if !valid_sx {
              out_meta[1usize] = pc as u64
              return ERR_BAD_FIELD
            }
          } else if off != 0i64 {
            out_meta[1usize] = pc as u64
            return ERR_BAD_FIELD
          }
        }
      } else if cls == CLS_JMP || cls == CLS_JMP32 {
        if code > JMP_JSLE {
          out_meta[1usize] = pc as u64
          return ERR_INVALID_OPCODE
        }
        if code == JMP_JA {
          if src_bit != SRC_K || dst != 0u8 || src != 0u8 {
            out_meta[1usize] = pc as u64
            return ERR_INVALID_OPCODE
          }
          if cls == CLS_JMP && imm != 0i64 {
            out_meta[1usize] = pc as u64
            return ERR_BAD_FIELD
          }
          if cls == CLS_JMP32 && off != 0i64 {
            out_meta[1usize] = pc as u64
            return ERR_BAD_FIELD
          }
        } else if code == JMP_CALL {
          if cls != CLS_JMP || src_bit != SRC_K || dst != 0u8 || src != 0u8 || off != 0i64 {
            out_meta[1usize] = pc as u64
            return ERR_INVALID_OPCODE
          }
          if imm != (HELPER_MAP_LOOKUP_ELEM as i64) && imm != (HELPER_TAIL_CALL as i64) && imm != (HELPER_CSUM_DIFF as i64) {
            out_meta[1usize] = pc as u64
            return ERR_INVALID_HELPER
          }
        } else if code == JMP_EXIT {
          if cls != CLS_JMP || src_bit != SRC_K || dst != 0u8 || src != 0u8 || off != 0i64 || imm != 0i64 {
            out_meta[1usize] = pc as u64
            return ERR_INVALID_OPCODE
          }
        } else {
          if src_bit == SRC_K && src != 0u8 {
            out_meta[1usize] = pc as u64
            return ERR_BAD_FIELD
          }
          if src_bit == SRC_X && imm != 0i64 {
            out_meta[1usize] = pc as u64
            return ERR_BAD_FIELD
          }
        }
      }

      // Fallthrough check for non-terminators
      let is_term: bool = (cls == CLS_JMP || cls == CLS_JMP32) && (code == JMP_JA || code == JMP_EXIT)
      if !is_term && pc + 1usize >= n {
        out_meta[1usize] = pc as u64
        return ERR_FALLTHROUGH_END
      }
      pc = pc + 1usize
    }

    // Validate jump targets against bounds & LD_IMM64 second slots
    for i in 0usize..n {
      if is_imm64_hi[i] != 0u8 { continue }
      let w: u64 = words[i]
      let op: u8 = (w & 255u64) as u8
      let cls: u8 = op & 7u8
      let code: u8 = op & 240u8
      if cls == CLS_JMP || cls == CLS_JMP32 {
        if code != JMP_CALL && code != JMP_EXIT {
          let joff: i64 = if cls == CLS_JMP32 && code == JMP_JA {
            sext32_i64((w >> 32u64) & U32_MASK)
          } else {
            sext16_i64((w >> 16u64) & 65535u64)
          }
          let tgt: i64 = (i as i64) + 1i64 + joff
          if tgt < 0i64 || tgt >= (n as i64) {
            out_meta[1usize] = i as u64
            return ERR_JUMP_OOB
          }
          if is_imm64_hi[tgt as usize] != 0u8 {
            out_meta[1usize] = i as u64
            return ERR_JUMP_MID_IMM64
          }
        }
      }
    }

    // ------------------------------------------------------------------------
    // Pass 2: Iterative 3-Color DFS on CFG (DAG / Loop + Unreachable Check)
    // ------------------------------------------------------------------------
    let mut color_dfs = alloc<u8>(n) in vr
    let mut dfs_node = alloc<usize>(n + 1usize) in vr
    let mut dfs_edge = alloc<u8>(n + 1usize) in vr
    for i in 0usize..n { color_dfs[i] = 0u8 }

    let mut sp: usize = 0usize
    dfs_node[0usize] = 0usize
    dfs_edge[0usize] = 0u8
    color_dfs[0usize] = 1u8
    sp = 1usize

    while sp > 0usize {
      let top: usize = sp - 1usize
      let cur: usize = dfs_node[top]
      let eidx: u8 = dfs_edge[top]
      let w: u64 = words[cur]
      let op: u8 = (w & 255u64) as u8
      let cls: u8 = op & 7u8
      let code: u8 = op & 240u8

      let mut has_next: bool = false
      let mut nxt: usize = 0usize
      if (cls == CLS_JMP || cls == CLS_JMP32) && code == JMP_EXIT {
        has_next = false
      } else if (cls == CLS_JMP || cls == CLS_JMP32) && code == JMP_JA {
        if eidx == 0u8 {
          let joff: i64 = if cls == CLS_JMP32 {
            sext32_i64((w >> 32u64) & U32_MASK)
          } else {
            sext16_i64((w >> 16u64) & 65535u64)
          }
          nxt = ((cur as i64) + 1i64 + joff) as usize
          has_next = true
          dfs_edge[top] = 1u8
        }
      } else if (cls == CLS_JMP || cls == CLS_JMP32) && code != JMP_CALL {
        if eidx == 0u8 {
          nxt = cur + 1usize
          has_next = true
          dfs_edge[top] = 1u8
        } else if eidx == 1u8 {
          let joff: i64 = sext16_i64((w >> 16u64) & 65535u64)
          nxt = ((cur as i64) + 1i64 + joff) as usize
          has_next = true
          dfs_edge[top] = 2u8
        }
      } else if op == OP_LD_IMM64 {
        if eidx == 0u8 {
          nxt = cur + 2usize
          has_next = true
          dfs_edge[top] = 1u8
        }
      } else {
        if eidx == 0u8 {
          nxt = cur + 1usize
          has_next = true
          dfs_edge[top] = 1u8
        }
      }

      if !has_next {
        color_dfs[cur] = 2u8
        sp = sp - 1usize
      } else {
        if color_dfs[nxt] == 1u8 {
          out_meta[1usize] = cur as u64
          return ERR_UNBOUNDED_LOOP
        }
        if color_dfs[nxt] == 0u8 {
          color_dfs[nxt] = 1u8
          dfs_node[sp] = nxt
          dfs_edge[sp] = 0u8
          sp = sp + 1usize
        }
      }
    }

    for i in 0usize..n {
      if is_imm64_hi[i] == 0u8 && color_dfs[i] == 0u8 {
        out_meta[1usize] = i as u64
        return ERR_UNREACHABLE_INSN
      }
    }

    // ------------------------------------------------------------------------
    // Pass 3: Path-Sensitive Abstract Interpretation (Worklist DFS)
    // ------------------------------------------------------------------------
    let mut wl_pc = alloc<usize>(MAX_VERIFIER_STATES) in vr
    let mut r_type = alloc<u8>(MAX_VERIFIER_STATES * NUM_REGS) in vr
    let mut r_id = alloc<u32>(MAX_VERIFIER_STATES * NUM_REGS) in vr
    let mut r_off = alloc<i64>(MAX_VERIFIER_STATES * NUM_REGS) in vr
    let mut r_range = alloc<u64>(MAX_VERIFIER_STATES * NUM_REGS) in vr
    let mut r_umin = alloc<u64>(MAX_VERIFIER_STATES * NUM_REGS) in vr
    let mut r_umax = alloc<u64>(MAX_VERIFIER_STATES * NUM_REGS) in vr
    let mut r_smin = alloc<i64>(MAX_VERIFIER_STATES * NUM_REGS) in vr
    let mut r_smax = alloc<i64>(MAX_VERIFIER_STATES * NUM_REGS) in vr
    let mut stk_tag = alloc<u8>(MAX_VERIFIER_STATES * STACK_SIZE) in vr
    let mut sp_type = alloc<u8>(MAX_VERIFIER_STATES * 64usize) in vr
    let mut sp_id = alloc<u32>(MAX_VERIFIER_STATES * 64usize) in vr
    let mut sp_off = alloc<i64>(MAX_VERIFIER_STATES * 64usize) in vr
    let mut sp_range = alloc<u64>(MAX_VERIFIER_STATES * 64usize) in vr

    // Initialize state 0: entry at pc=0, r1=PTR_TO_CTX, r10=PTR_TO_STACK(off=0)
    wl_pc[0usize] = 0usize
    for r in 0usize..NUM_REGS {
      r_type[r] = REG_NOT_INIT
      r_id[r] = 0u32
      r_off[r] = 0i64
      r_range[r] = 0u64
      r_umin[r] = 0u64
      r_umax[r] = 0u64
      r_smin[r] = 0i64
      r_smax[r] = 0i64
    }
    r_type[1usize] = REG_PTR_TO_CTX
    r_type[10usize] = REG_PTR_TO_STACK
    for b in 0usize..STACK_SIZE { stk_tag[b] = STACK_INVALID }
    for p in 0usize..64usize {
      sp_type[p] = REG_NOT_INIT
      sp_id[p] = 0u32
      sp_off[p] = 0i64
      sp_range[p] = 0u64
    }

    let mut wl_top: usize = 1usize
    let mut next_id: u32 = 1u32
    let mut total_steps: usize = 0usize
    let mut visited_states: u64 = 1u64
    let mut max_stack_depth: u64 = 0u64

    while wl_top > 0usize {
      let cur_s: usize = wl_top - 1usize
      if cur_s >= MAX_VERIFIER_STATES {
        out_meta[1usize] = 0u64
        return ERR_COMPLEXITY_LIMIT
      }
      let mut cpc: usize = wl_pc[cur_s]
      let rb: usize = cur_s * NUM_REGS
      let sb: usize = cur_s * STACK_SIZE
      let pb: usize = cur_s * 64usize

      let mut state_done: bool = false
      while !state_done {
        total_steps = total_steps + 1usize
        if total_steps > MAX_VERIFIER_STEPS {
          out_meta[1usize] = cpc as u64
          return ERR_COMPLEXITY_LIMIT
        }

        let w: u64 = words[cpc]
        let op: u8 = (w & 255u64) as u8
        let dst: usize = ((w >> 8u64) & 15u64) as usize
        let src: usize = ((w >> 12u64) & 15u64) as usize
        if dst >= NUM_REGS || src >= NUM_REGS {
          out_meta[1usize] = cpc as u64
          return ERR_INVALID_REG
        }
        let off: i64 = sext16_i64((w >> 16u64) & 65535u64)
        let imm: i64 = sext32_i64((w >> 32u64) & U32_MASK)
        let cls: u8 = op & 7u8
        let src_bit: u8 = op & 8u8
        let code: u8 = op & 240u8
        if rb >= r_type.len() || rb >= r_id.len() || rb >= r_off.len() || rb >= r_range.len() || rb >= r_umin.len() || rb >= r_umax.len() || rb >= r_smin.len() || rb >= r_smax.len() {
          out_meta[1usize] = cpc as u64
          return ERR_COMPLEXITY_LIMIT
        }
        let di: usize = rb + dst
        let si: usize = rb + src
        if di >= r_type.len() || di >= r_id.len() || di >= r_off.len() || di >= r_range.len() || di >= r_umin.len() || di >= r_umax.len() || di >= r_smin.len() || di >= r_smax.len() || si >= r_type.len() || si >= r_id.len() || si >= r_off.len() || si >= r_range.len() || si >= r_umin.len() || si >= r_umax.len() || si >= r_smin.len() || si >= r_smax.len() {
          out_meta[1usize] = cpc as u64
          return ERR_COMPLEXITY_LIMIT
        }

        // --- LD_IMM64 ---
        if op == OP_LD_IMM64 {
          let w2: u64 = words[cpc + 1usize]
          let imm64: u64 = ((w >> 32u64) & U32_MASK) | (((w2 >> 32u64) & U32_MASK) << 32u64)
          if src == 1usize {
            r_type[di] = REG_CONST_PTR_TO_MAP
            r_id[di] = 0u32
            r_off[di] = imm
            r_range[di] = 0u64
            r_umin[di] = 0u64
            r_umax[di] = 0u64
            r_smin[di] = 0i64
            r_smax[di] = 0i64
          } else {
            v_set_const(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, imm64)
          }
          cpc = cpc + 2usize
          continue
        }

        // --- LDX / LDXSX ---
        if cls == CLS_LDX {
          let stype: u8 = r_type[si]
          let sz: usize = mem_size_bytes(op)
          let mode: u8 = op & 224u8
          if stype == REG_NOT_INIT {
            out_meta[1usize] = cpc as u64
            return ERR_UNINIT_REG
          }
          if stype == REG_PTR_TO_CTX {
            if mode != MODE_MEM || sz != 4usize {
              out_meta[1usize] = cpc as u64
              return ERR_CTX_ACCESS
            }
            let aoff: i64 = r_off[si] + off
            if aoff == 0i64 || aoff == 8i64 {
              r_type[di] = REG_PTR_TO_PACKET
              r_id[di] = next_id
              next_id = next_id + 1u32
              r_off[di] = 0i64
              r_range[di] = 0u64
              r_umin[di] = 0u64
              r_umax[di] = 0u64
              r_smin[di] = 0i64
              r_smax[di] = 0i64
            } else if aoff == 4i64 {
              r_type[di] = REG_PTR_TO_PACKET_END
              r_id[di] = 0u32
              r_off[di] = 0i64
              r_range[di] = 0u64
              r_umin[di] = 0u64
              r_umax[di] = 0u64
              r_smin[di] = 0i64
              r_smax[di] = 0i64
            } else if aoff == 12i64 {
              r_type[di] = REG_SCALAR
              r_id[di] = 0u32
              r_off[di] = 0i64
              r_range[di] = 0u64
              r_umin[di] = 0u64
              r_umax[di] = 65535u64
              r_smin[di] = 0i64
              r_smax[di] = 65535i64
            } else {
              out_meta[1usize] = cpc as u64
              return ERR_CTX_ACCESS
            }
          } else if stype == REG_PTR_TO_PACKET {
            let start: i64 = r_off[si] + off
            let end: i64 = start + (sz as i64)
            if start < 0i64 || (end as u64) > r_range[si] {
              out_meta[1usize] = cpc as u64
              return ERR_UNCHECKED_PKT_ACCESS
            }
            v_set_unknown_scalar(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, false)
            if mode == MODE_MEM {
              if sz == 1usize { r_umax[di] = 255u64; r_smin[di] = 0i64; r_smax[di] = 255i64 }
              else if sz == 2usize { r_umax[di] = 65535u64; r_smin[di] = 0i64; r_smax[di] = 65535i64 }
              else if sz == 4usize { r_umax[di] = U32_MASK; r_smin[di] = 0i64; r_smax[di] = 4294967295i64 }
            } else {
              if sz == 1usize { r_smin[di] = -128i64; r_smax[di] = 127i64 }
              else if sz == 2usize { r_smin[di] = -32768i64; r_smax[di] = 32767i64 }
              else if sz == 4usize { r_smin[di] = -2147483648i64; r_smax[di] = 2147483647i64 }
            }
          } else if stype == REG_PTR_TO_STACK {
            let start: i64 = r_off[si] + off
            let end: i64 = start + (sz as i64)
            if start < -512i64 || end > 0i64 {
              out_meta[1usize] = cpc as u64
              return ERR_STACK_OOB
            }
            let depth: u64 = (-start) as u64
            if depth > max_stack_depth { max_stack_depth = depth }
            let idx0: usize = (512i64 + start) as usize
            let mut all_spill: bool = sz == 8usize && ((idx0 & 7usize) == 0usize) && mode == MODE_MEM
            for bi in 0usize..sz {
              let t: u8 = stk_tag[sb + idx0 + bi]
              if t == STACK_INVALID {
                out_meta[1usize] = cpc as u64
                return ERR_UNINIT_STACK_READ
              }
              if t != STACK_SPILL { all_spill = false }
            }
            if all_spill {
              let slot: usize = idx0 / 8usize
              r_type[di] = sp_type[pb + slot]
              r_id[di] = sp_id[pb + slot]
              r_off[di] = sp_off[pb + slot]
              r_range[di] = sp_range[pb + slot]
              r_umin[di] = 0u64
              r_umax[di] = 0u64
              r_smin[di] = 0i64
              r_smax[di] = 0i64
            } else {
              v_set_unknown_scalar(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, false)
              if mode == MODE_MEM {
                if sz == 1usize { r_umax[di] = 255u64; r_smin[di] = 0i64; r_smax[di] = 255i64 }
                else if sz == 2usize { r_umax[di] = 65535u64; r_smin[di] = 0i64; r_smax[di] = 65535i64 }
                else if sz == 4usize { r_umax[di] = U32_MASK; r_smin[di] = 0i64; r_smax[di] = 4294967295i64 }
              }
            }
          } else if stype == REG_PTR_TO_MAP_VALUE_OR_NULL {
            out_meta[1usize] = cpc as u64
            return ERR_NULL_MAP_DEREF
          } else if stype == REG_PTR_TO_MAP_VALUE {
            let start: i64 = r_off[si] + off
            let end: i64 = start + (sz as i64)
            if start < 0i64 || end > (MAP_VAL_SIZE as i64) {
              out_meta[1usize] = cpc as u64
              return ERR_MAP_OOB
            }
            v_set_unknown_scalar(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, false)
            if mode == MODE_MEM {
              if sz == 1usize { r_umax[di] = 255u64; r_smin[di] = 0i64; r_smax[di] = 255i64 }
              else if sz == 2usize { r_umax[di] = 65535u64; r_smin[di] = 0i64; r_smax[di] = 65535i64 }
              else if sz == 4usize { r_umax[di] = U32_MASK; r_smin[di] = 0i64; r_smax[di] = 4294967295i64 }
            }
          } else {
            out_meta[1usize] = cpc as u64
            return ERR_BAD_PTR_ARITH
          }
          cpc = cpc + 1usize
          continue
        }

        // --- ST / STX ---
        if cls == CLS_ST || cls == CLS_STX {
          let dtype: u8 = r_type[di]
          let sz: usize = mem_size_bytes(op)
          if dtype == REG_NOT_INIT {
            out_meta[1usize] = cpc as u64
            return ERR_UNINIT_REG
          }
          let mut src_is_ptr: bool = false
          if cls == CLS_STX {
            let stype: u8 = r_type[si]
            if stype == REG_NOT_INIT {
              out_meta[1usize] = cpc as u64
              return ERR_UNINIT_REG
            }
            src_is_ptr = stype != REG_SCALAR
          }
          if dtype == REG_PTR_TO_CTX {
            out_meta[1usize] = cpc as u64
            return ERR_CTX_ACCESS
          } else if dtype == REG_PTR_TO_STACK {
            let start: i64 = r_off[di] + off
            let end: i64 = start + (sz as i64)
            if start < -512i64 || end > 0i64 {
              out_meta[1usize] = cpc as u64
              return ERR_STACK_OOB
            }
            let depth: u64 = (-start) as u64
            if depth > max_stack_depth { max_stack_depth = depth }
            let idx0: usize = (512i64 + start) as usize
            if src_is_ptr {
              if sz != 8usize || (idx0 & 7usize) != 0usize {
                out_meta[1usize] = cpc as u64
                return ERR_BAD_PTR_ARITH
              }
              let slot: usize = idx0 / 8usize
              sp_type[pb + slot] = r_type[si]
              sp_id[pb + slot] = r_id[si]
              sp_off[pb + slot] = r_off[si]
              sp_range[pb + slot] = r_range[si]
              for bi in 0usize..8usize { stk_tag[sb + idx0 + bi] = STACK_SPILL }
            } else {
              // Invalidate any overlapping spill slot
              let s_lo: usize = idx0 / 8usize
              let s_hi: usize = (idx0 + sz - 1usize) / 8usize
              for sl in s_lo..(s_hi + 1usize) {
                if sp_type[pb + sl] != REG_NOT_INIT {
                  sp_type[pb + sl] = REG_NOT_INIT
                  for k in 0usize..8usize {
                    if stk_tag[sb + sl * 8usize + k] == STACK_SPILL {
                      stk_tag[sb + sl * 8usize + k] = STACK_MISC
                    }
                  }
                }
              }
              for bi in 0usize..sz { stk_tag[sb + idx0 + bi] = STACK_MISC }
            }
          } else if dtype == REG_PTR_TO_PACKET {
            // Read-only XDP packet buffer: reject packet mutation fail-closed
            out_meta[1usize] = cpc as u64
            return ERR_BAD_PTR_ARITH
          } else if dtype == REG_PTR_TO_MAP_VALUE_OR_NULL {
            out_meta[1usize] = cpc as u64
            return ERR_NULL_MAP_DEREF
          } else if dtype == REG_PTR_TO_MAP_VALUE {
            if src_is_ptr {
              out_meta[1usize] = cpc as u64
              return ERR_BAD_PTR_ARITH
            }
            let start: i64 = r_off[di] + off
            let end: i64 = start + (sz as i64)
            if start < 0i64 || end > (MAP_VAL_SIZE as i64) {
              out_meta[1usize] = cpc as u64
              return ERR_MAP_OOB
            }
          } else {
            out_meta[1usize] = cpc as u64
            return ERR_BAD_PTR_ARITH
          }
          cpc = cpc + 1usize
          continue
        }

        // --- ALU64 / ALU32 ---
        if cls == CLS_ALU64 || cls == CLS_ALU {
          let is32: bool = cls == CLS_ALU
          if code == ALU_MOV {
            if src_bit == SRC_K {
              let v: u64 = if is32 { i64_to_u64(imm) & U32_MASK } else { i64_to_u64(imm) }
              v_set_const(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, v)
            } else {
              if r_type[si] == REG_NOT_INIT {
                out_meta[1usize] = cpc as u64
                return ERR_UNINIT_REG
              }
              if !is32 && off == 0i64 {
                r_type[di] = r_type[si]
                r_id[di] = r_id[si]
                r_off[di] = r_off[si]
                r_range[di] = r_range[si]
                r_umin[di] = r_umin[si]
                r_umax[di] = r_umax[si]
                r_smin[di] = r_smin[si]
                r_smax[di] = r_smax[si]
              } else {
                if r_type[si] != REG_SCALAR {
                  out_meta[1usize] = cpc as u64
                  return ERR_BAD_PTR_ARITH
                }
                if r_umin[si] == r_umax[si] {
                  let mut v: u64 = r_umin[si]
                  if off == 8i64 { v = sext8_u64(v) }
                  else if off == 16i64 { v = sext16_u64(v) }
                  else if off == 32i64 { v = sext32_u64(v) }
                  if is32 { v = v & U32_MASK }
                  v_set_const(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, v)
                } else {
                  v_set_unknown_scalar(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, is32)
                  if !is32 {
                    if off == 8i64 { r_smin[di] = -128i64; r_smax[di] = 127i64 }
                    else if off == 16i64 { r_smin[di] = -32768i64; r_smax[di] = 32767i64 }
                    else if off == 32i64 { r_smin[di] = -2147483648i64; r_smax[di] = 2147483647i64 }
                  }
                }
              }
            }
            cpc = cpc + 1usize
            continue
          }

          // All other ALU ops read dst
          if r_type[di] == REG_NOT_INIT {
            out_meta[1usize] = cpc as u64
            return ERR_UNINIT_REG
          }
          if src_bit == SRC_X && code != ALU_NEG && code != ALU_END {
            if r_type[si] == REG_NOT_INIT {
              out_meta[1usize] = cpc as u64
              return ERR_UNINIT_REG
            }
          }

          // Pointer arithmetic cases (64-bit ADD / SUB only)
          let dtype: u8 = r_type[di]
          if dtype != REG_SCALAR {
            if is32 {
              out_meta[1usize] = cpc as u64
              return ERR_BAD_PTR_ARITH
            }
            if code == ALU_ADD {
              if src_bit == SRC_K {
                if dtype == REG_PTR_TO_PACKET {
                  let noff: i64 = r_off[di] + imm
                  if noff < 0i64 || noff > 65535i64 {
                    out_meta[1usize] = cpc as u64
                    return ERR_BAD_PTR_ARITH
                  }
                  r_off[di] = noff
                } else if dtype == REG_PTR_TO_STACK {
                  let noff: i64 = r_off[di] + imm
                  if noff < -512i64 || noff > 0i64 {
                    out_meta[1usize] = cpc as u64
                    return ERR_STACK_OOB
                  }
                  r_off[di] = noff
                } else if dtype == REG_PTR_TO_MAP_VALUE {
                  let noff: i64 = r_off[di] + imm
                  if noff < 0i64 || noff > (MAP_VAL_SIZE as i64) {
                    out_meta[1usize] = cpc as u64
                    return ERR_MAP_OOB
                  }
                  r_off[di] = noff
                } else {
                  out_meta[1usize] = cpc as u64
                  return ERR_BAD_PTR_ARITH
                }
              } else {
                if r_type[si] != REG_SCALAR {
                  out_meta[1usize] = cpc as u64
                  return ERR_BAD_PTR_ARITH
                }
                if dtype == REG_PTR_TO_PACKET {
                  if r_umin[si] == r_umax[si] && r_umax[si] <= 65535u64 {
                    let noff: i64 = r_off[di] + (r_umin[si] as i64)
                    if noff < 0i64 || noff > 65535i64 {
                      out_meta[1usize] = cpc as u64
                      return ERR_BAD_PTR_ARITH
                    }
                    r_off[di] = noff
                  } else {
                    if r_smin[si] < 0i64 || r_umax[si] > 65535u64 {
                      out_meta[1usize] = cpc as u64
                      return ERR_BAD_PTR_ARITH
                    }
                    // Variable bounded positive offset -> fresh packet ptr id, must re-check data_end
                    r_id[di] = next_id
                    next_id = next_id + 1u32
                    r_off[di] = 0i64
                    r_range[di] = 0u64
                  }
                } else if dtype == REG_PTR_TO_STACK && r_umin[si] == r_umax[si] {
                  let noff: i64 = r_off[di] + r_smin[si]
                  if noff < -512i64 || noff > 0i64 {
                    out_meta[1usize] = cpc as u64
                    return ERR_STACK_OOB
                  }
                  r_off[di] = noff
                } else {
                  out_meta[1usize] = cpc as u64
                  return ERR_BAD_PTR_ARITH
                }
              }
              cpc = cpc + 1usize
              continue
            } else if code == ALU_SUB {
              if src_bit == SRC_X && (dtype == REG_PTR_TO_PACKET_END || dtype == REG_PTR_TO_PACKET) && r_type[si] == REG_PTR_TO_PACKET {
                v_set_unknown_scalar(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, false)
                r_umin[di] = 0u64
                r_umax[di] = 65535u64
                r_smin[di] = 0i64
                r_smax[di] = 65535i64
                cpc = cpc + 1usize
                continue
              }
              if src_bit == SRC_K && dtype == REG_PTR_TO_STACK {
                let noff: i64 = r_off[di] - imm
                if noff < -512i64 || noff > 0i64 {
                  out_meta[1usize] = cpc as u64
                  return ERR_STACK_OOB
                }
                r_off[di] = noff
                cpc = cpc + 1usize
                continue
              }
              out_meta[1usize] = cpc as u64
              return ERR_BAD_PTR_ARITH
            } else {
              out_meta[1usize] = cpc as u64
              return ERR_BAD_PTR_ARITH
            }
          }

          // Scalar ALU ops: reject scalar + pointer
          if src_bit == SRC_X && code != ALU_NEG && code != ALU_END && r_type[si] != REG_SCALAR {
            out_meta[1usize] = cpc as u64
            return ERR_BAD_PTR_ARITH
          }

          // END_LE / END_BE / BSWAP
          if code == ALU_END {
            let is_const: bool = r_umin[di] == r_umax[di]
            if is_const {
              let v: u64 = r_umin[di]
              let mut res: u64 = v
              if cls == CLS_ALU && src_bit == SRC_K {
                // TO_LE on LE host: zero-extend 16/32
                if imm == 16i64 { res = v & 65535u64 }
                else if imm == 32i64 { res = v & U32_MASK }
              } else {
                // TO_BE or BSWAP
                if imm == 16i64 { res = bswap16(v) }
                else if imm == 32i64 { res = bswap32(v) }
                else { res = bswap64(v) }
              }
              v_set_const(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, res)
            } else {
              v_set_unknown_scalar(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, false)
              if imm == 16i64 { r_umax[di] = 65535u64; r_smin[di] = 0i64; r_smax[di] = 65535i64 }
              else if imm == 32i64 { r_umax[di] = U32_MASK; r_smin[di] = 0i64; r_smax[di] = 4294967295i64 }
            }
            cpc = cpc + 1usize
            continue
          }

          // NEG
          if code == ALU_NEG {
            if r_umin[di] == r_umax[di] {
              let mut res: u64 = wneg64(r_umin[di])
              if is32 { res = res & U32_MASK }
              v_set_const(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, res)
            } else {
              v_set_unknown_scalar(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, is32)
            }
            cpc = cpc + 1usize
            continue
          }

          // Prepare src bounds for scalar binary ALU
          let mut s_umin: u64 = 0u64
          let mut s_umax: u64 = 0u64
          let mut s_smin: i64 = 0i64
          let mut s_smax: i64 = 0i64
          if src_bit == SRC_K {
            let kv: u64 = if is32 { i64_to_u64(imm) & U32_MASK } else { i64_to_u64(imm) }
            s_umin = kv; s_umax = kv
            s_smin = u64_to_i64(kv); s_smax = s_smin
          } else {
            s_umin = r_umin[si]; s_umax = r_umax[si]
            s_smin = r_smin[si]; s_smax = r_smax[si]
            if is32 {
              if s_umin == s_umax {
                let k32: u64 = s_umin & U32_MASK
                s_umin = k32; s_umax = k32; s_smin = k32 as i64; s_smax = k32 as i64
              } else {
                if s_umax > U32_MASK { s_umin = 0u64; s_umax = U32_MASK }
                s_smin = s_umin as i64; s_smax = s_umax as i64
              }
            }
          }

          // Check div/mod by zero statically
          if code == ALU_DIV || code == ALU_MOD {
            if src_bit == SRC_K {
              let kv: u64 = if is32 { i64_to_u64(imm) & U32_MASK } else { i64_to_u64(imm) }
              if kv == 0u64 {
                out_meta[1usize] = cpc as u64
                return ERR_DIV_BY_ZERO
              }
            } else {
              if s_umin == 0u64 && s_umax == 0u64 {
                out_meta[1usize] = cpc as u64
                return ERR_DIV_BY_ZERO
              }
            }
          }

          // Check shift amount statically (< 64 for ALU64, < 32 for ALU32)
          if code == ALU_LSH || code == ALU_RSH || code == ALU_ARSH {
            let lim: u64 = if is32 { 32u64 } else { 64u64 }
            if src_bit == SRC_K {
              if imm < 0i64 || (imm as u64) >= lim {
                out_meta[1usize] = cpc as u64
                return ERR_INVALID_SHIFT
              }
            } else {
              if r_smin[si] < 0i64 || s_umax >= lim {
                out_meta[1usize] = cpc as u64
                return ERR_INVALID_SHIFT
              }
            }
          }

          let d_const: bool = r_umin[di] == r_umax[di]
          let s_const: bool = s_umin == s_umax
          let d_umin: u64 = if is32 && d_const { r_umin[di] & U32_MASK } else if is32 && r_umax[di] > U32_MASK { 0u64 } else { r_umin[di] }
          let d_umax: u64 = if is32 && d_const { r_umax[di] & U32_MASK } else if is32 && r_umax[di] > U32_MASK { U32_MASK } else { r_umax[di] }

          if d_const && s_const {
            let a: u64 = d_umin
            let b: u64 = s_umin
            let mut res: u64 = 0u64
            if code == ALU_ADD { res = wrapping_add(a, b) }
            else if code == ALU_SUB { res = wsub64(a, b) }
            else if code == ALU_MUL { res = wrapping_mul(a, b) }
            else if code == ALU_DIV {
              if off == 1i64 { res = if is32 { sdiv32_rfc(a, b) } else { sdiv64_rfc(a, b) } }
              else { res = if b == 0u64 { 0u64 } else { a / b } }
            } else if code == ALU_MOD {
              if off == 1i64 { res = if is32 { smod32_rfc(a, b) } else { smod64_rfc(a, b) } }
              else { res = if b == 0u64 { a } else { a % b } }
            } else if code == ALU_OR { res = a | b }
            else if code == ALU_AND { res = a & b }
            else if code == ALU_XOR { res = a ^ b }
            else if code == ALU_LSH { res = a << (b & (if is32 { 31u64 } else { 63u64 })) }
            else if code == ALU_RSH { res = a >> (b & (if is32 { 31u64 } else { 63u64 })) }
            else if code == ALU_ARSH { res = if is32 { arsh32(a, b) } else { arsh64(a, b) } }
            if is32 { res = res & U32_MASK }
            v_set_const(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, res)
          } else {
            v_set_unknown_scalar(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, is32)
            let max_w: u64 = if is32 { U32_MASK } else { U64_MAX }
            if code == ALU_ADD {
              if d_umax <= max_w - s_umax {
                r_umin[di] = d_umin + s_umin
                r_umax[di] = d_umax + s_umax
              }
            } else if code == ALU_SUB {
              if d_umin >= s_umax {
                r_umin[di] = d_umin - s_umax
                r_umax[di] = d_umax - s_umin
              }
            } else if code == ALU_MUL {
              if d_umax <= 65535u64 && s_umax <= 65535u64 {
                r_umin[di] = d_umin * s_umin
                r_umax[di] = d_umax * s_umax
              }
            } else if code == ALU_AND {
              r_umin[di] = 0u64
              r_umax[di] = if d_umax < s_umax { d_umax } else { s_umax }
            } else if code == ALU_OR {
              r_umin[di] = if d_umin > s_umin { d_umin } else { s_umin }
              r_umax[di] = mask_above_u64(d_umax | s_umax) & max_w
            } else if code == ALU_XOR {
              r_umin[di] = 0u64
              r_umax[di] = mask_above_u64(d_umax | s_umax) & max_w
            } else if code == ALU_LSH {
              if d_umax <= (max_w >> s_umax) {
                r_umin[di] = d_umin << s_umin
                r_umax[di] = d_umax << s_umax
              }
            } else if code == ALU_RSH {
              r_umin[di] = d_umin >> s_umax
              r_umax[di] = d_umax >> s_umin
            } else if code == ALU_DIV && off == 0i64 {
              if s_umin > 0u64 {
                r_umin[di] = d_umin / s_umax
                r_umax[di] = d_umax / s_umin
              }
            } else if code == ALU_MOD && off == 0i64 {
              if s_umax > 0u64 {
                r_umin[di] = 0u64
                r_umax[di] = if d_umax < s_umax - 1u64 { d_umax } else { s_umax - 1u64 }
              }
            }
            v_sync_scalar_bounds(r_umin, r_umax, r_smin, r_smax, di)
          }
          cpc = cpc + 1usize
          continue
        }

        // --- JMP / JMP32 ---
        if cls == CLS_JMP || cls == CLS_JMP32 {
          if code == JMP_EXIT {
            if r_type[rb + 0usize] == REG_NOT_INIT {
              out_meta[1usize] = cpc as u64
              return ERR_UNINIT_R0_EXIT
            }
            if r_type[rb + 0usize] != REG_SCALAR {
              out_meta[1usize] = cpc as u64
              return ERR_PTR_LEAK_EXIT
            }
            state_done = true
            wl_top = wl_top - 1usize
            continue
          }

          if code == JMP_JA {
            let joff: i64 = if cls == CLS_JMP32 { imm } else { off }
            cpc = ((cpc as i64) + 1i64 + joff) as usize
            continue
          }

          if code == JMP_CALL {
            let hid: i32 = imm as i32
            if hid == HELPER_MAP_LOOKUP_ELEM {
              // r1: CONST_PTR_TO_MAP, r2: PTR_TO_STACK with 4 initialized bytes
              if r_type[rb + 1usize] != REG_CONST_PTR_TO_MAP || r_type[rb + 2usize] != REG_PTR_TO_STACK {
                out_meta[1usize] = cpc as u64
                return ERR_BAD_HELPER_ARG
              }
              let kstart: i64 = r_off[rb + 2usize]
              if kstart < -512i64 || kstart + 4i64 > 0i64 {
                out_meta[1usize] = cpc as u64
                return ERR_STACK_OOB
              }
              let kidx: usize = (512i64 + kstart) as usize
              for bi in 0usize..4usize {
                if stk_tag[sb + kidx + bi] == STACK_INVALID {
                  out_meta[1usize] = cpc as u64
                  return ERR_UNINIT_STACK_READ
                }
              }
              // Clobber r1..r5; r0 = PTR_TO_MAP_VALUE_OR_NULL
              r_type[rb + 0usize] = REG_PTR_TO_MAP_VALUE_OR_NULL
              r_id[rb + 0usize] = next_id
              next_id = next_id + 1u32
              r_off[rb + 0usize] = 0i64
              r_range[rb + 0usize] = MAP_VAL_SIZE as u64
              r_umin[rb + 0usize] = 0u64
              r_umax[rb + 0usize] = 0u64
              r_smin[rb + 0usize] = 0i64
              r_smax[rb + 0usize] = 0i64
            } else if hid == HELPER_TAIL_CALL {
              // r1: PTR_TO_CTX(0), r2: CONST_PTR_TO_MAP, r3: SCALAR
              if r_type[rb + 1usize] != REG_PTR_TO_CTX || r_off[rb + 1usize] != 0i64 || r_type[rb + 2usize] != REG_CONST_PTR_TO_MAP || r_type[rb + 3usize] != REG_SCALAR {
                out_meta[1usize] = cpc as u64
                return ERR_BAD_HELPER_ARG
              }
              v_set_const(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, rb + 0usize, 0u64)
            } else if hid == HELPER_CSUM_DIFF {
              // r1: from_ptr (PKT/STACK or scalar 0 if r2==0), r2: from_size (const mult of 4)
              // r3: to_ptr (PKT/STACK or scalar 0 if r4==0), r4: to_size (const mult of 4)
              // r5: seed (SCALAR)
              if r_type[rb + 2usize] != REG_SCALAR || r_type[rb + 4usize] != REG_SCALAR || r_type[rb + 5usize] != REG_SCALAR {
                out_meta[1usize] = cpc as u64
                return ERR_BAD_HELPER_ARG
              }
              if r_umin[rb + 2usize] != r_umax[rb + 2usize] || r_umin[rb + 4usize] != r_umax[rb + 4usize] {
                out_meta[1usize] = cpc as u64
                return ERR_BAD_HELPER_ARG
              }
              let fsz: u64 = r_umin[rb + 2usize]
              let tsz: u64 = r_umin[rb + 4usize]
              if (fsz & 3u64) != 0u64 || (tsz & 3u64) != 0u64 || fsz > 512u64 || tsz > 512u64 {
                out_meta[1usize] = cpc as u64
                return ERR_BAD_HELPER_ARG
              }
              if fsz > 0u64 {
                let ft: u8 = r_type[rb + 1usize]
                if ft == REG_PTR_TO_PACKET {
                  if r_off[rb + 1usize] < 0i64 || (r_off[rb + 1usize] as u64) + fsz > r_range[rb + 1usize] {
                    out_meta[1usize] = cpc as u64
                    return ERR_UNCHECKED_PKT_ACCESS
                  }
                } else if ft == REG_PTR_TO_STACK {
                  let s0: i64 = r_off[rb + 1usize]
                  if s0 < -512i64 || s0 + (fsz as i64) > 0i64 {
                    out_meta[1usize] = cpc as u64
                    return ERR_STACK_OOB
                  }
                  let idx0: usize = (512i64 + s0) as usize
                  for bi in 0usize..(fsz as usize) {
                    if stk_tag[sb + idx0 + bi] == STACK_INVALID {
                      out_meta[1usize] = cpc as u64
                      return ERR_UNINIT_STACK_READ
                    }
                  }
                } else {
                  out_meta[1usize] = cpc as u64
                  return ERR_BAD_HELPER_ARG
                }
              }
              if tsz > 0u64 {
                let tt: u8 = r_type[rb + 3usize]
                if tt == REG_PTR_TO_PACKET {
                  if r_off[rb + 3usize] < 0i64 || (r_off[rb + 3usize] as u64) + tsz > r_range[rb + 3usize] {
                    out_meta[1usize] = cpc as u64
                    return ERR_UNCHECKED_PKT_ACCESS
                  }
                } else if tt == REG_PTR_TO_STACK {
                  let s0: i64 = r_off[rb + 3usize]
                  if s0 < -512i64 || s0 + (tsz as i64) > 0i64 {
                    out_meta[1usize] = cpc as u64
                    return ERR_STACK_OOB
                  }
                  let idx0: usize = (512i64 + s0) as usize
                  for bi in 0usize..(tsz as usize) {
                    if stk_tag[sb + idx0 + bi] == STACK_INVALID {
                      out_meta[1usize] = cpc as u64
                      return ERR_UNINIT_STACK_READ
                    }
                  }
                } else {
                  out_meta[1usize] = cpc as u64
                  return ERR_BAD_HELPER_ARG
                }
              }
              v_set_unknown_scalar(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, rb + 0usize, true)
            } else {
              out_meta[1usize] = cpc as u64
              return ERR_INVALID_HELPER
            }
            // Clobber caller-saved r1..r5
            for cr in 1usize..6usize {
              r_type[rb + cr] = REG_NOT_INIT
              r_id[rb + cr] = 0u32
              r_off[rb + cr] = 0i64
              r_range[rb + cr] = 0u64
            }
            cpc = cpc + 1usize
            continue
          }

          // Conditional JMP / JMP32
          if r_type[di] == REG_NOT_INIT {
            out_meta[1usize] = cpc as u64
            return ERR_UNINIT_REG
          }
          if src_bit == SRC_X && r_type[si] == REG_NOT_INIT {
            out_meta[1usize] = cpc as u64
            return ERR_UNINIT_REG
          }

          let tgt: usize = ((cpc as i64) + 1i64 + off) as usize
          let fall: usize = cpc + 1usize
          let is_j32: bool = cls == CLS_JMP32

          // Reject invalid pointer comparisons
          let dt_j: u8 = r_type[di]
          if src_bit == SRC_K {
            if dt_j != REG_SCALAR {
              let ok_null_chk: bool = !is_j32 && dt_j == REG_PTR_TO_MAP_VALUE_OR_NULL && imm == 0i64 && (code == JMP_JEQ || code == JMP_JNE)
              if !ok_null_chk {
                out_meta[1usize] = cpc as u64
                return ERR_BAD_PTR_ARITH
              }
            }
          } else {
            let st_j: u8 = r_type[si]
            if dt_j != REG_SCALAR || st_j != REG_SCALAR {
              let ok_pkt_cmp: bool = !is_j32 && (dt_j == REG_PTR_TO_PACKET || dt_j == REG_PTR_TO_PACKET_END) && (st_j == REG_PTR_TO_PACKET || st_j == REG_PTR_TO_PACKET_END)
              let ok_map_cmp: bool = !is_j32 && dt_j == REG_PTR_TO_MAP_VALUE && st_j == REG_PTR_TO_MAP_VALUE
              let ok_null_x: bool = !is_j32 && dt_j == REG_PTR_TO_MAP_VALUE_OR_NULL && st_j == REG_SCALAR && r_umin[si] == 0u64 && r_umax[si] == 0u64 && (code == JMP_JEQ || code == JMP_JNE)
              if !ok_pkt_cmp && !ok_map_cmp && !ok_null_x {
                out_meta[1usize] = cpc as u64
                return ERR_BAD_PTR_ARITH
              }
            }
          }

          // Check constant-folded scalar branch feasibility
          let mut can_take: bool = true
          let mut can_fall: bool = true
          if r_type[di] == REG_SCALAR && r_umin[di] == r_umax[di] {
            let mut has_sc: bool = false
            let mut bv: u64 = 0u64
            if src_bit == SRC_K {
              has_sc = true
              bv = if is_j32 { i64_to_u64(imm) & U32_MASK } else { i64_to_u64(imm) }
            } else if r_type[si] == REG_SCALAR && r_umin[si] == r_umax[si] {
              has_sc = true
              bv = if is_j32 { r_umin[si] & U32_MASK } else { r_umin[si] }
            }
            if has_sc {
              let av: u64 = if is_j32 { r_umin[di] & U32_MASK } else { r_umin[di] }
              let mut cond: bool = false
              if code == JMP_JEQ { cond = av == bv }
              else if code == JMP_JNE { cond = av != bv }
              else if code == JMP_JGT { cond = av > bv }
              else if code == JMP_JGE { cond = av >= bv }
              else if code == JMP_JLT { cond = av < bv }
              else if code == JMP_JLE { cond = av <= bv }
              else if code == JMP_JSET { cond = (av & bv) != 0u64 }
              else if code == JMP_JSGT { cond = if is_j32 { slt32(bv, av) } else { slt64(bv, av) } }
              else if code == JMP_JSGE { cond = if is_j32 { sle32(bv, av) } else { sle64(bv, av) } }
              else if code == JMP_JSLT { cond = if is_j32 { slt32(av, bv) } else { slt64(av, bv) } }
              else if code == JMP_JSLE { cond = if is_j32 { sle32(av, bv) } else { sle64(av, bv) } }
              if cond { can_fall = false } else { can_take = false }
            }
          }

          if can_take && !can_fall {
            cpc = tgt
            continue
          }
          if !can_take && can_fall {
            cpc = fall
            continue
          }

          // Split: push taken branch as new worklist state, continue fallthrough in cur_s
          if wl_top >= MAX_VERIFIER_STATES {
            out_meta[1usize] = cpc as u64
            return ERR_COMPLEXITY_LIMIT
          }
          let taken_s: usize = wl_top
          if taken_s >= MAX_VERIFIER_STATES {
            out_meta[1usize] = cpc as u64
            return ERR_COMPLEXITY_LIMIT
          }
          wl_top = wl_top + 1usize
          visited_states = visited_states + 1u64
          wl_pc[taken_s] = tgt
          v_copy_state(taken_s, cur_s, r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, stk_tag, sp_type, sp_id, sp_off, sp_range)

          // Refine packet bounds (64-bit JMP only!)
          if !is_j32 && src_bit == SRC_X {
            let dt: u8 = r_type[di]
            let st: u8 = r_type[si]
            if dt == REG_PTR_TO_PACKET && st == REG_PTR_TO_PACKET_END && r_off[di] >= 0i64 {
              let r_val: u64 = r_off[di] as u64
              let pid: u32 = r_id[di]
              if code == JMP_JGT {
                // fallthrough: dst <= data_end
                v_propagate_pkt_range(cur_s, pid, r_val, r_type, r_id, r_range, sp_type, sp_id, sp_range)
              } else if code == JMP_JGE {
                // fallthrough: dst < data_end -> range >= r_val + 1
                v_propagate_pkt_range(cur_s, pid, r_val + 1u64, r_type, r_id, r_range, sp_type, sp_id, sp_range)
              } else if code == JMP_JLE {
                // taken: dst <= data_end
                v_propagate_pkt_range(taken_s, pid, r_val, r_type, r_id, r_range, sp_type, sp_id, sp_range)
              } else if code == JMP_JLT {
                // taken: dst < data_end
                v_propagate_pkt_range(taken_s, pid, r_val + 1u64, r_type, r_id, r_range, sp_type, sp_id, sp_range)
              }
            } else if dt == REG_PTR_TO_PACKET_END && st == REG_PTR_TO_PACKET && r_off[si] >= 0i64 {
              let r_val: u64 = r_off[si] as u64
              let pid: u32 = r_id[si]
              if code == JMP_JLT {
                // fallthrough: data_end >= src -> src <= data_end
                v_propagate_pkt_range(cur_s, pid, r_val, r_type, r_id, r_range, sp_type, sp_id, sp_range)
              } else if code == JMP_JLE {
                // fallthrough: data_end > src -> src < data_end
                v_propagate_pkt_range(cur_s, pid, r_val + 1u64, r_type, r_id, r_range, sp_type, sp_id, sp_range)
              } else if code == JMP_JGE {
                // taken: data_end >= src
                v_propagate_pkt_range(taken_s, pid, r_val, r_type, r_id, r_range, sp_type, sp_id, sp_range)
              } else if code == JMP_JGT {
                // taken: data_end > src
                v_propagate_pkt_range(taken_s, pid, r_val + 1u64, r_type, r_id, r_range, sp_type, sp_id, sp_range)
              }
            }
          }

          // Refine map NULL checks (64-bit JMP against 0)
          if !is_j32 && r_type[di] == REG_PTR_TO_MAP_VALUE_OR_NULL {
            let is_zero_cmp: bool = (src_bit == SRC_K && imm == 0i64) || (src_bit == SRC_X && r_type[si] == REG_SCALAR && r_umin[si] == 0u64 && r_umax[si] == 0u64)
            if is_zero_cmp {
              let mid: u32 = r_id[di]
              if code == JMP_JEQ {
                v_refine_map_null(taken_s, mid, true, r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, sp_type, sp_id)
                v_refine_map_null(cur_s, mid, false, r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, sp_type, sp_id)
              } else if code == JMP_JNE {
                v_refine_map_null(taken_s, mid, false, r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, sp_type, sp_id)
                v_refine_map_null(cur_s, mid, true, r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, sp_type, sp_id)
              }
            }
          }

          // Refine scalar range on K comparisons (64-bit)
          if !is_j32 && src_bit == SRC_K && r_type[di] == REG_SCALAR {
            let kv: u64 = i64_to_u64(imm)
            let t_di: usize = taken_s * NUM_REGS + dst
            if t_di >= r_type.len() || t_di >= r_id.len() || t_di >= r_off.len() || t_di >= r_range.len() || t_di >= r_umin.len() || t_di >= r_umax.len() || t_di >= r_smin.len() || t_di >= r_smax.len() {
              out_meta[1usize] = cpc as u64
              return ERR_COMPLEXITY_LIMIT
            }
            if code == JMP_JEQ {
              v_set_const(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, t_di, kv)
            } else if code == JMP_JNE {
              v_set_const(r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, di, kv)
            } else if code == JMP_JGT {
              if kv < U64_MAX && r_umin[t_di] <= kv { r_umin[t_di] = kv + 1u64 }
              if r_umax[di] > kv { r_umax[di] = kv }
            } else if code == JMP_JGE {
              if r_umin[t_di] < kv { r_umin[t_di] = kv }
              if kv > 0u64 && r_umax[di] >= kv { r_umax[di] = kv - 1u64 }
            } else if code == JMP_JLT {
              if kv > 0u64 && r_umax[t_di] >= kv { r_umax[t_di] = kv - 1u64 }
              if r_umin[di] < kv { r_umin[di] = kv }
            } else if code == JMP_JLE {
              if r_umax[t_di] > kv { r_umax[t_di] = kv }
              if kv < U64_MAX && r_umin[di] <= kv { r_umin[di] = kv + 1u64 }
            } else if code == JMP_JSGT {
              if imm < I64_MAX_I && r_smin[t_di] <= imm { r_smin[t_di] = imm + 1i64 }
              if r_smax[di] > imm { r_smax[di] = imm }
            } else if code == JMP_JSGE {
              if r_smin[t_di] < imm { r_smin[t_di] = imm }
              if imm > i64_min_val() && r_smax[di] >= imm { r_smax[di] = imm - 1i64 }
            } else if code == JMP_JSLT {
              if imm > i64_min_val() && r_smax[t_di] >= imm { r_smax[t_di] = imm - 1i64 }
              if r_smin[di] < imm { r_smin[di] = imm }
            } else if code == JMP_JSLE {
              if r_smax[t_di] > imm { r_smax[t_di] = imm }
              if imm < I64_MAX_I && r_smin[di] <= imm { r_smin[di] = imm + 1i64 }
            }
            v_sync_scalar_bounds(r_umin, r_umax, r_smin, r_smax, di)
            v_sync_scalar_bounds(r_umin, r_umax, r_smin, r_smax, t_di)
            // Prune infeasible branches after interval narrowing
            let fall_bad: bool = r_umin[di] > r_umax[di] || r_smin[di] > r_smax[di]
            let taken_bad: bool = r_umin[t_di] > r_umax[t_di] || r_smin[t_di] > r_smax[t_di]
            if taken_bad && !fall_bad {
              wl_top = wl_top - 1usize
              cpc = fall
              continue
            }
            if fall_bad && !taken_bad {
              v_copy_state(cur_s, taken_s, r_type, r_id, r_off, r_range, r_umin, r_umax, r_smin, r_smax, stk_tag, sp_type, sp_id, sp_off, sp_range)
              wl_top = wl_top - 1usize
              cpc = tgt
              continue
            }
          }

          // Advance cur_s to fallthrough; taken_s is now top of stack so swap cur_s pc
          wl_pc[cur_s] = fall
          state_done = true
        }
      }
    }

    out_meta[2usize] = visited_states
    out_meta[3usize] = max_stack_depth
    VERIFY_OK
  }
}

// ============================================================================
// 4. High-Speed 64-bit RFC 9669 eBPF Virtual Machine
// ============================================================================

fn mem_load_le(buf: &[u8], idx: usize, sz: usize) -> u64 {
  if idx + sz > buf.len() { return 0u64 }
  if sz == 1usize {
    return buf[idx] as u64
  }
  if sz == 2usize {
    return (buf[idx] as u64) | ((buf[idx + 1usize] as u64) << 8u64)
  }
  if sz == 4usize {
    return (buf[idx] as u64) | ((buf[idx + 1usize] as u64) << 8u64) | ((buf[idx + 2usize] as u64) << 16u64) | ((buf[idx + 3usize] as u64) << 24u64)
  }
  let lo: u64 = (buf[idx] as u64) | ((buf[idx + 1usize] as u64) << 8u64) | ((buf[idx + 2usize] as u64) << 16u64) | ((buf[idx + 3usize] as u64) << 24u64)
  let hi: u64 = (buf[idx + 4usize] as u64) | ((buf[idx + 5usize] as u64) << 8u64) | ((buf[idx + 6usize] as u64) << 16u64) | ((buf[idx + 7usize] as u64) << 24u64)
  lo | (hi << 32u64)
}

fn mem_store_le(buf: &mut [u8], idx: usize, sz: usize, v: u64) -> () {
  buf[idx] = (v & 255u64) as u8
  if sz == 1usize { return }
  buf[idx + 1usize] = ((v >> 8u64) & 255u64) as u8
  if sz == 2usize { return }
  buf[idx + 2usize] = ((v >> 16u64) & 255u64) as u8
  buf[idx + 3usize] = ((v >> 24u64) & 255u64) as u8
  if sz == 4usize { return }
  buf[idx + 4usize] = ((v >> 32u64) & 255u64) as u8
  buf[idx + 5usize] = ((v >> 40u64) & 255u64) as u8
  buf[idx + 6usize] = ((v >> 48u64) & 255u64) as u8
  buf[idx + 7usize] = ((v >> 56u64) & 255u64) as u8
}

fn csum_add_u16_slice(sum0: u64, buf: &[u8], off: usize, len: usize, invert: bool) -> u64 {
  let mut s: u64 = sum0
  let mut i: usize = 0usize
  while i + 1usize < len {
    let w: u64 = (buf[off + i] as u64) | ((buf[off + i + 1usize] as u64) << 8u64)
    let term: u64 = if invert { w ^ 65535u64 } else { w }
    s = s + term
    i = i + 2usize
  }
  s
}

// Execute verified eBPF program words[prog_off .. prog_off + prog_len].
// Caller provides reusable regs[16] and stack[512] for zero-alloc hot loops.
// Returns r0 (XDP action or scalar); writes executed insn count to out_insns[0].
fn ebpf_exec(
  words: &[u64], prog_off: usize, prog_len: usize,
  pkt: &[u8], pkt_off: usize, pkt_len: usize, ifindex: u64,
  maps: &mut [u8],
  regs: &mut [u64], stack: &mut [u8],
  out_insns: &mut [u64]
) -> u64 {
  if regs.len() < 16usize || stack.len() < STACK_SIZE || maps.len() < TOTAL_MAP_BYTES { return 0u64 }
  if prog_off + prog_len > words.len() || pkt_off + pkt_len > pkt.len() || out_insns.len() < 1usize { return 0u64 }
  regs[1usize] = SEG_CTX_BASE
  regs[10usize] = SEG_STACK_BASE + (STACK_SIZE as u64)

  let mut pc: usize = 0usize
  let mut steps: u64 = 0u64

  while pc < prog_len {
    steps = steps + 1u64
    let w: u64 = words[prog_off + pc]
    let op: u8 = (w & 255u64) as u8
    let dst: usize = ((w >> 8u64) & 15u64) as usize
    let src: usize = ((w >> 12u64) & 15u64) as usize
    let off_u16: u64 = (w >> 16u64) & 65535u64
    let imm_u32: u64 = (w >> 32u64) & U32_MASK
    let cls: u8 = op & 7u8

    // --- Fast path: LDX (most common in XDP packet filters) ---
    if cls == CLS_LDX {
      let addr: u64 = wrapping_add(regs[src], sext16_u64(off_u16))
      let seg: u64 = addr >> SEG_SHIFT
      let aoff: usize = (addr & SEG_OFF_MASK) as usize
      if op == OP_LDXB {
        let mut val: u64 = 0u64
        if seg == SEG_PKT_ID {
          if aoff < pkt_len { val = pkt[pkt_off + aoff] as u64 }
        } else if seg == SEG_STACK_ID {
          if aoff < STACK_SIZE { val = stack[aoff] as u64 }
        } else if seg == SEG_MAP_ID {
          if aoff < TOTAL_MAP_BYTES { val = maps[aoff] as u64 }
        }
        regs[dst] = val
        pc = pc + 1usize
        continue
      }
      if op == OP_LDXH {
        let mut val: u64 = 0u64
        if seg == SEG_PKT_ID {
          if aoff + 2usize <= pkt_len {
            let p0: usize = pkt_off + aoff
            val = (pkt[p0] as u64) | ((pkt[p0 + 1usize] as u64) << 8u64)
          }
        } else if seg == SEG_STACK_ID {
          if aoff + 2usize <= STACK_SIZE {
            val = (stack[aoff] as u64) | ((stack[aoff + 1usize] as u64) << 8u64)
          }
        } else if seg == SEG_MAP_ID {
          if aoff + 2usize <= TOTAL_MAP_BYTES {
            val = (maps[aoff] as u64) | ((maps[aoff + 1usize] as u64) << 8u64)
          }
        }
        regs[dst] = val
        pc = pc + 1usize
        continue
      }
      if op == OP_LDXW && seg == SEG_CTX_ID {
        if aoff == 0usize || aoff == 8usize { regs[dst] = SEG_PKT_BASE }
        else if aoff == 4usize { regs[dst] = SEG_PKT_BASE + (pkt_len as u64) }
        else if aoff == 12usize { regs[dst] = ifindex }
        else { regs[dst] = 0u64 }
        pc = pc + 1usize
        continue
      }
      let sz: usize = mem_size_bytes(op)
      let mut val: u64 = 0u64
      if seg == SEG_PKT_ID {
        if aoff + sz <= pkt_len {
          val = mem_load_le(pkt, pkt_off + aoff, sz)
        }
      } else if seg == SEG_CTX_ID {
        if aoff == 0usize || aoff == 8usize { val = SEG_PKT_BASE }
        else if aoff == 4usize { val = SEG_PKT_BASE + (pkt_len as u64) }
        else if aoff == 12usize { val = ifindex }
      } else if seg == SEG_STACK_ID {
        if aoff + sz <= STACK_SIZE {
          val = mem_load_le(stack, aoff, sz)
        }
      } else if seg == SEG_MAP_ID {
        if aoff + sz <= TOTAL_MAP_BYTES {
          val = mem_load_le(maps, aoff, sz)
        }
      }
      if (op & 224u8) == MODE_MEMSX {
        if sz == 1usize { val = sext8_u64(val) }
        else if sz == 2usize { val = sext16_u64(val) }
        else if sz == 4usize { val = sext32_u64(val) }
      }
      regs[dst] = val
      pc = pc + 1usize
      continue
    }

    // --- ALU64 ---
    if cls == CLS_ALU64 {
      let code: u8 = op & 240u8
      let rv: u64 = if (op & 8u8) != 0u8 { regs[src] } else { sext32_u64(imm_u32) }
      if code == ALU_MOV {
        if (op & 8u8) != 0u8 && off_u16 != 0u64 {
          if off_u16 == 8u64 { regs[dst] = sext8_u64(rv) }
          else if off_u16 == 16u64 { regs[dst] = sext16_u64(rv) }
          else { regs[dst] = sext32_u64(rv) }
        } else {
          regs[dst] = rv
        }
      } else if code == ALU_ADD { regs[dst] = wrapping_add(regs[dst], rv) }
      else if code == ALU_SUB { regs[dst] = wsub64(regs[dst], rv) }
      else if code == ALU_AND { regs[dst] = regs[dst] & rv }
      else if code == ALU_OR { regs[dst] = regs[dst] | rv }
      else if code == ALU_XOR { regs[dst] = regs[dst] ^ rv }
      else if code == ALU_LSH { regs[dst] = regs[dst] << (rv & 63u64) }
      else if code == ALU_RSH { regs[dst] = regs[dst] >> (rv & 63u64) }
      else if code == ALU_ARSH { regs[dst] = arsh64(regs[dst], rv) }
      else if code == ALU_MUL { regs[dst] = wrapping_mul(regs[dst], rv) }
      else if code == ALU_NEG { regs[dst] = wneg64(regs[dst]) }
      else if code == ALU_DIV {
        if off_u16 == 1u64 { regs[dst] = sdiv64_rfc(regs[dst], rv) }
        else { regs[dst] = if rv == 0u64 { 0u64 } else { regs[dst] / rv } }
      } else if code == ALU_MOD {
        if off_u16 == 1u64 { regs[dst] = smod64_rfc(regs[dst], rv) }
        else { regs[dst] = if rv == 0u64 { regs[dst] } else { regs[dst] % rv } }
      } else if code == ALU_END {
        if imm_u32 == 16u64 { regs[dst] = bswap16(regs[dst]) }
        else if imm_u32 == 32u64 { regs[dst] = bswap32(regs[dst]) }
        else { regs[dst] = bswap64(regs[dst]) }
      }
      pc = pc + 1usize
      continue
    }

    // --- JMP / JMP32 ---
    if cls == CLS_JMP || cls == CLS_JMP32 {
      let code: u8 = op & 240u8
      if code == JMP_EXIT {
        out_insns[0usize] = steps
        return regs[0usize]
      }
      if code == JMP_JA {
        let joff_u: u64 = if cls == CLS_JMP32 { sext32_u64(imm_u32) } else { sext16_u64(off_u16) }
        pc = wrapping_add(pc as u64, wrapping_add(1u64, joff_u)) as usize
        continue
      }
      if code == JMP_CALL {
        let hid: i32 = sext32_i64(imm_u32) as i32
        if hid == HELPER_MAP_LOOKUP_ELEM {
          let map_id: usize = (regs[1usize] & SEG_OFF_MASK) as usize
          let kaddr: u64 = regs[2usize]
          let koff: usize = (kaddr & SEG_OFF_MASK) as usize
          let key: usize = if koff + 4usize <= STACK_SIZE { mem_load_le(stack, koff, 4usize) as usize } else { MAP_ENTRIES }
          if map_id < NUM_MAPS && key < MAP_ENTRIES {
            regs[0usize] = SEG_MAP_BASE + ((map_id * MAP_STRIDE + key * MAP_VAL_SIZE) as u64)
          } else {
            regs[0usize] = 0u64
          }
        } else if hid == HELPER_CSUM_DIFF {
          let faddr: u64 = regs[1usize]
          let fsz: usize = (regs[2usize] & 1023u64) as usize
          let taddr: u64 = regs[3usize]
          let tsz: usize = (regs[4usize] & 1023u64) as usize
          let mut acc: u64 = regs[5usize] & U32_MASK
          if fsz > 0usize {
            let fseg: u64 = faddr >> SEG_SHIFT
            let foff: usize = (faddr & SEG_OFF_MASK) as usize
            if fseg == SEG_PKT_ID && foff + fsz <= pkt_len {
              acc = csum_add_u16_slice(acc, pkt, pkt_off + foff, fsz, true)
            } else if fseg == SEG_STACK_ID && foff + fsz <= STACK_SIZE {
              acc = csum_add_u16_slice(acc, stack, foff, fsz, true)
            }
          }
          if tsz > 0usize {
            let tseg: u64 = taddr >> SEG_SHIFT
            let toff: usize = (taddr & SEG_OFF_MASK) as usize
            if tseg == SEG_PKT_ID && toff + tsz <= pkt_len {
              acc = csum_add_u16_slice(acc, pkt, pkt_off + toff, tsz, false)
            } else if tseg == SEG_STACK_ID && toff + tsz <= STACK_SIZE {
              acc = csum_add_u16_slice(acc, stack, toff, tsz, false)
            }
          }
          while (acc >> 16u64) != 0u64 {
            acc = (acc & 65535u64) + (acc >> 16u64)
          }
          regs[0usize] = acc & U32_MASK
        } else if hid == HELPER_TAIL_CALL {
          regs[0usize] = 0u64
        }
        pc = pc + 1usize
        continue
      }

      let is32: bool = cls == CLS_JMP32
      let a: u64 = if is32 { regs[dst] & U32_MASK } else { regs[dst] }
      let b: u64 = if (op & 8u8) != 0u8 {
        if is32 { regs[src] & U32_MASK } else { regs[src] }
      } else {
        if is32 { imm_u32 } else { sext32_u64(imm_u32) }
      }
      let mut take: bool = false
      if code == JMP_JEQ { take = a == b }
      else if code == JMP_JNE { take = a != b }
      else if code == JMP_JGT { take = a > b }
      else if code == JMP_JGE { take = a >= b }
      else if code == JMP_JLT { take = a < b }
      else if code == JMP_JLE { take = a <= b }
      else if code == JMP_JSET { take = (a & b) != 0u64 }
      else if code == JMP_JSGT { take = if is32 { slt32(b, a) } else { slt64(b, a) } }
      else if code == JMP_JSGE { take = if is32 { sle32(b, a) } else { sle64(b, a) } }
      else if code == JMP_JSLT { take = if is32 { slt32(a, b) } else { slt64(a, b) } }
      else if code == JMP_JSLE { take = if is32 { sle32(a, b) } else { sle64(a, b) } }
      if take {
        pc = wrapping_add(pc as u64, wrapping_add(1u64, sext16_u64(off_u16))) as usize
      } else {
        pc = pc + 1usize
      }
      continue
    }

    // --- ALU32 (zero-extends low 32 bits into 64-bit dst) ---
    if cls == CLS_ALU {
      let code: u8 = op & 240u8
      if code == ALU_END {
        if (op & 8u8) == 0u8 {
          // END_LE on LE host
          if imm_u32 == 16u64 { regs[dst] = regs[dst] & 65535u64 }
          else if imm_u32 == 32u64 { regs[dst] = regs[dst] & U32_MASK }
        } else {
          // END_BE
          if imm_u32 == 16u64 { regs[dst] = bswap16(regs[dst]) }
          else if imm_u32 == 32u64 { regs[dst] = bswap32(regs[dst]) }
          else { regs[dst] = bswap64(regs[dst]) }
        }
        pc = pc + 1usize
        continue
      }
      let a: u64 = regs[dst] & U32_MASK
      let b: u64 = if (op & 8u8) != 0u8 { regs[src] & U32_MASK } else { imm_u32 }
      let mut res: u64 = 0u64
      if code == ALU_MOV {
        if (op & 8u8) != 0u8 && off_u16 != 0u64 {
          if off_u16 == 8u64 { res = sext8_u64(b) & U32_MASK }
          else { res = sext16_u64(b) & U32_MASK }
        } else {
          res = b
        }
      } else if code == ALU_ADD { res = wrapping_add(a, b) & U32_MASK }
      else if code == ALU_SUB { res = wsub64(a, b) & U32_MASK }
      else if code == ALU_MUL { res = wrapping_mul(a, b) & U32_MASK }
      else if code == ALU_DIV {
        if off_u16 == 1u64 { res = sdiv32_rfc(a, b) }
        else { res = if b == 0u64 { 0u64 } else { (a / b) & U32_MASK } }
      } else if code == ALU_MOD {
        if off_u16 == 1u64 { res = smod32_rfc(a, b) }
        else { res = if b == 0u64 { a } else { (a % b) & U32_MASK } }
      } else if code == ALU_OR { res = (a | b) & U32_MASK }
      else if code == ALU_AND { res = (a & b) & U32_MASK }
      else if code == ALU_XOR { res = (a ^ b) & U32_MASK }
      else if code == ALU_LSH { res = (a << (b & 31u64)) & U32_MASK }
      else if code == ALU_RSH { res = a >> (b & 31u64) }
      else if code == ALU_ARSH { res = arsh32(a, b) }
      else if code == ALU_NEG { res = wneg64(a) & U32_MASK }
      regs[dst] = res
      pc = pc + 1usize
      continue
    }

    // --- ST / STX ---
    if cls == CLS_ST || cls == CLS_STX {
      let addr: u64 = wrapping_add(regs[dst], sext16_u64(off_u16))
      let seg: u64 = addr >> SEG_SHIFT
      let aoff: usize = (addr & SEG_OFF_MASK) as usize
      let sz: usize = mem_size_bytes(op)
      let val: u64 = if cls == CLS_STX { regs[src] } else { sext32_u64(imm_u32) }
      if seg == SEG_STACK_ID {
        if aoff + sz <= STACK_SIZE {
          mem_store_le(stack, aoff, sz, val)
        }
      } else if seg == SEG_MAP_ID {
        if aoff + sz <= TOTAL_MAP_BYTES {
          mem_store_le(maps, aoff, sz, val)
        }
      }
      pc = pc + 1usize
      continue
    }

    // --- LD_IMM64 ---
    if op == OP_LD_IMM64 {
      let w2: u64 = words[prog_off + pc + 1usize]
      if src == 1usize {
        regs[dst] = SEG_MAP_BASE | imm_u32
      } else {
        regs[dst] = imm_u32 | (((w2 >> 32u64) & U32_MASK) << 32u64)
      }
      pc = pc + 2usize
      continue
    }

    pc = pc + 1usize
  }

  out_insns[0usize] = steps
  regs[0usize]
}

// ============================================================================
// 5. Built-In Verified XDP Packet-Filter Corpus (6 Programs)
// ============================================================================
// Opcode constructors
const ALU64_ADD_K: u8 = 7u8     // 0x07
const ALU64_ADD_X: u8 = 15u8    // 0x0f
const ALU64_SUB_K: u8 = 23u8    // 0x17
const ALU64_SUB_X: u8 = 31u8    // 0x1f
const ALU64_MUL_K: u8 = 39u8    // 0x27
const ALU64_MUL_X: u8 = 47u8    // 0x2f
const ALU64_DIV_K: u8 = 55u8    // 0x37
const ALU64_DIV_X: u8 = 63u8    // 0x3f
const ALU64_OR_K: u8 = 71u8     // 0x47
const ALU64_OR_X: u8 = 79u8     // 0x4f
const ALU64_AND_K: u8 = 87u8    // 0x57
const ALU64_AND_X: u8 = 95u8    // 0x5f
const ALU64_LSH_K: u8 = 103u8   // 0x67
const ALU64_LSH_X: u8 = 111u8   // 0x6f
const ALU64_RSH_K: u8 = 119u8   // 0x77
const ALU64_RSH_X: u8 = 127u8   // 0x7f
const ALU64_NEG: u8 = 135u8     // 0x87
const ALU64_MOD_K: u8 = 151u8   // 0x97
const ALU64_MOD_X: u8 = 159u8   // 0x9f
const ALU64_XOR_K: u8 = 167u8   // 0xa7
const ALU64_XOR_X: u8 = 175u8   // 0xaf
const ALU64_MOV_K: u8 = 183u8   // 0xb7
const ALU64_MOV_X: u8 = 191u8   // 0xbf
const ALU64_ARSH_K: u8 = 199u8  // 0xc7
const ALU64_ARSH_X: u8 = 207u8  // 0xcf
const ALU64_BSWAP: u8 = 215u8   // 0xd7

const ALU32_ADD_K: u8 = 4u8     // 0x04
const ALU32_ADD_X: u8 = 12u8    // 0x0c
const ALU32_SUB_K: u8 = 20u8    // 0x14
const ALU32_SUB_X: u8 = 28u8    // 0x1c
const ALU32_MUL_K: u8 = 36u8    // 0x24
const ALU32_DIV_K: u8 = 52u8    // 0x34
const ALU32_DIV_X: u8 = 60u8    // 0x3c
const ALU32_OR_K: u8 = 68u8     // 0x44
const ALU32_AND_K: u8 = 84u8    // 0x54
const ALU32_LSH_K: u8 = 100u8   // 0x64
const ALU32_RSH_K: u8 = 116u8   // 0x74
const ALU32_NEG: u8 = 132u8     // 0x84
const ALU32_MOD_K: u8 = 148u8   // 0x94
const ALU32_MOD_X: u8 = 156u8   // 0x9c
const ALU32_XOR_K: u8 = 164u8   // 0xa4
const ALU32_MOV_K: u8 = 180u8   // 0xb4
const ALU32_MOV_X: u8 = 188u8   // 0xbc
const ALU32_ARSH_K: u8 = 196u8  // 0xc4
const ALU32_END_LE: u8 = 212u8  // 0xd4
const ALU32_END_BE: u8 = 220u8  // 0xdc

const JMP_JA_OP: u8 = 5u8       // 0x05
const JMP32_JA_OP: u8 = 6u8     // 0x06
const JMP_JEQ_K: u8 = 21u8      // 0x15
const JMP_JEQ_X: u8 = 29u8      // 0x1d
const JMP_JGT_K: u8 = 37u8      // 0x25
const JMP_JGT_X: u8 = 45u8      // 0x2d
const JMP_JGE_K: u8 = 53u8      // 0x35
const JMP_JGE_X: u8 = 61u8      // 0x3d
const JMP_JSET_K: u8 = 69u8     // 0x45
const JMP_JNE_K: u8 = 85u8      // 0x55
const JMP_JNE_X: u8 = 93u8      // 0x5d
const JMP_JSGT_K: u8 = 101u8    // 0x65
const JMP_JSGE_K: u8 = 117u8    // 0x75
const JMP_CALL_OP: u8 = 133u8   // 0x85
const JMP_EXIT_OP: u8 = 149u8   // 0x95
const JMP_JLT_K: u8 = 165u8     // 0xa5
const JMP_JLT_X: u8 = 173u8     // 0xad
const JMP_JLE_K: u8 = 181u8     // 0xb5
const JMP_JLE_X: u8 = 189u8     // 0xbd
const JMP_JSLT_K: u8 = 197u8    // 0xc5
const JMP_JSLE_K: u8 = 213u8    // 0xd5

const JMP32_JEQ_K: u8 = 22u8    // 0x16
const JMP32_JGT_K: u8 = 38u8    // 0x26
const JMP32_JNE_K: u8 = 86u8    // 0x56
const JMP32_JSLT_K: u8 = 198u8  // 0xc6

// Build one of the 6 verified XDP corpus programs into raw[0..len]. Returns byte length.
fn build_corpus_prog(id: usize, raw: &mut [u8]) -> usize {
  region br {
    let mut n = alloc<usize>(1usize) in br
    n[0usize] = 0usize

    if id == 0usize {
      // Prog 0: xdp_drop_malformed_ipv4
      // Verifies Eth(14) + IPv4(20): ver==4, ihl>=5, ttl>0, tot_len >= ihl*4 && tot_len <= pkt_len-14
      // 0: r2 = *(u32*)(r1 + 0)       (data)
      // 1: r3 = *(u32*)(r1 + 4)       (data_end)
      // 2: r4 = r2
      // 3: r4 += 34                   (14 eth + 20 ipv4)
      // 4: if r4 > r3 goto drop (22)  off = +17 -> pc 22
      // 5: r5 = *(u16*)(r2 + 12)      (ethertype)
      // 6: r5 = be16(r5)
      // 7: if r5 != 0x0800 goto pass (20) off = +12 -> pc 20
      // 8: r5 = *(u8*)(r2 + 14)       (ver_ihl)
      // 9: r6 = r5
      // 10: r6 >>= 4
      // 11: if r6 != 4 goto drop (22) off = +10 -> pc 22
      // 12: r5 &= 15
      // 13: r5 <<= 2                  (ihl_bytes)
      // 14: if r5 < 20 goto drop (22) off = +7 -> pc 22
      // 15: r6 = *(u8*)(r2 + 22)      (ttl)
      // 16: if r6 == 0 goto drop (22) off = +5 -> pc 22
      // 17: r7 = *(u16*)(r2 + 16)     (tot_len)
      // 18: r7 = be16(r7)
      // 19: if r7 < r5 goto drop (22) off = +2 -> pc 22
      // 20: r0 = XDP_PASS (2)
      // 21: exit
      // 22: r0 = XDP_DROP (1)
      // 23: exit
      emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)
      emit_insn(raw, n, OP_LDXW, 3u8, 1u8, 4i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 34i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 17i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 5u8, 2u8, 12i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 5u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JNE_K, 5u8, 0u8, 12i64, 2048i64)
      emit_insn(raw, n, OP_LDXB, 5u8, 2u8, 14i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 6u8, 5u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_RSH_K, 6u8, 0u8, 0i64, 4i64)
      emit_insn(raw, n, JMP_JNE_K, 6u8, 0u8, 10i64, 4i64)
      emit_insn(raw, n, ALU64_AND_K, 5u8, 0u8, 0i64, 15i64)
      emit_insn(raw, n, ALU64_LSH_K, 5u8, 0u8, 0i64, 2i64)
      emit_insn(raw, n, JMP_JLT_K, 5u8, 0u8, 7i64, 20i64)
      emit_insn(raw, n, OP_LDXB, 6u8, 2u8, 22i64, 0i64)
      emit_insn(raw, n, JMP_JEQ_K, 6u8, 0u8, 5i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 7u8, 2u8, 16i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 7u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JLT_X, 7u8, 5u8, 2i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 2i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 1usize {
      // Prog 1: xdp_allow_tcp443_udp53 (variable IPv4 IHL + L4 port check)
      // 0: r2 = *(u32*)(r1 + 0)       (data)
      // 1: r3 = *(u32*)(r1 + 4)       (data_end)
      // 2: r4 = r2
      // 3: r4 += 34
      // 4: if r4 > r3 goto drop (28)  off = +23 -> pc 28
      // 5: r5 = *(u16*)(r2 + 12)
      // 6: r5 = be16(r5)
      // 7: if r5 != 0x0800 goto drop (28) off = +20 -> pc 28
      // 8: r5 = *(u8*)(r2 + 14)       (ver_ihl)
      // 9: r6 = r5
      // 10: r6 >>= 4
      // 11: if r6 != 4 goto drop (28) off = +16 -> pc 28
      // 12: r5 &= 15
      // 13: r5 <<= 2                  (ihl bytes in [0, 60])
      // 14: if r5 < 20 goto drop (28) off = +13 -> pc 28
      // 15: r7 = *(u8*)(r2 + 23)      (proto)
      // 16: r6 = r2
      // 17: r6 += 14
      // 18: r6 += r5                  (variable L4 ptr, fresh packet id)
      // 19: r4 = r6
      // 20: r4 += 4                   (need 4 bytes of L4 header for dst port)
      // 21: if r4 > r3 goto drop (28) off = +6 -> pc 28
      // 22: r8 = *(u16*)(r6 + 2)      (dst port)
      // 23: r8 = be16(r8)
      // 24: if r7 == 6 goto chk_tcp (30) off = +5 -> pc 30
      // 25: if r7 != 17 goto drop (28)   off = +2 -> pc 28
      // 26: if r8 == 53 goto pass (31)   off = +4 -> pc 31
      // 27: ja drop (28)                 off = +0 -> pc 28
      // 28: r0 = XDP_DROP (1)
      // 29: exit
      // 30: if r8 != 443 goto drop (28)  off = -3? NO! No backward jumps! Jump forward:
      // Let's lay out purely forward (DAG!):
      // 24: if r7 == 6 goto chk_tcp (27) off = +2 -> pc 27
      // 25: if r7 == 17 goto chk_udp (29) off = +3 -> pc 29
      // 26: ja drop (33)                 off = +6 -> pc 33
      // 27: if r8 == 443 goto pass (31)  off = +3 -> pc 31
      // 28: ja drop (33)                 off = +4 -> pc 33
      // 29: if r8 == 53 goto pass (31)   off = +1 -> pc 31
      // 30: ja drop (33)                 off = +2 -> pc 33
      // 31: r0 = XDP_PASS (2)
      // 32: exit
      // 33: r0 = XDP_DROP (1)
      // 34: exit
      emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)
      emit_insn(raw, n, OP_LDXW, 3u8, 1u8, 4i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 34i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 28i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 5u8, 2u8, 12i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 5u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JNE_K, 5u8, 0u8, 25i64, 2048i64)
      emit_insn(raw, n, OP_LDXB, 5u8, 2u8, 14i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 6u8, 5u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_RSH_K, 6u8, 0u8, 0i64, 4i64)
      emit_insn(raw, n, JMP_JNE_K, 6u8, 0u8, 21i64, 4i64)
      emit_insn(raw, n, ALU64_AND_K, 5u8, 0u8, 0i64, 15i64)
      emit_insn(raw, n, ALU64_LSH_K, 5u8, 0u8, 0i64, 2i64)
      emit_insn(raw, n, JMP_JLT_K, 5u8, 0u8, 18i64, 20i64)
      emit_insn(raw, n, OP_LDXB, 7u8, 2u8, 23i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 6u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 6u8, 0u8, 0i64, 14i64)
      emit_insn(raw, n, ALU64_ADD_X, 6u8, 5u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 6u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 4i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 11i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 8u8, 6u8, 2i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 8u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JEQ_K, 7u8, 0u8, 2i64, 6i64)
      emit_insn(raw, n, JMP_JEQ_K, 7u8, 0u8, 3i64, 17i64)
      emit_insn(raw, n, JMP_JA_OP, 0u8, 0u8, 6i64, 0i64)
      emit_insn(raw, n, JMP_JEQ_K, 8u8, 0u8, 3i64, 443i64)
      emit_insn(raw, n, JMP_JA_OP, 0u8, 0u8, 4i64, 0i64)
      emit_insn(raw, n, JMP_JEQ_K, 8u8, 0u8, 1i64, 53i64)
      emit_insn(raw, n, JMP_JA_OP, 0u8, 0u8, 2i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 2i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 2usize {
      // Prog 2: xdp_vlan_l4_filter (802.1Q / 802.1ad VLAN tag skip + L4 port 80/443/53)
      // 0: r2 = *(u32*)(r1 + 0)
      // 1: r3 = *(u32*)(r1 + 4)
      // 2: r4 = r2; 3: r4 += 14
      // 4: if r4 > r3 goto drop (30)   off = +25 -> pc 30
      // 5: r5 = *(u16*)(r2 + 12)       (ethertype)
      // 6: r5 = be16(r5)
      // 7: r6 = r2; 8: r6 += 14        (default L3 ptr)
      // 9: if r5 == 0x8100 goto vlan (12) off = +2 -> pc 12
      // 10: if r5 == 0x88a8 goto vlan (12) off = +1 -> pc 12
      // 11: ja check_ip (17)           off = +5 -> pc 17
      // 12: r4 = r2; 13: r4 += 18
      // 14: if r4 > r3 goto drop (30)  off = +15 -> pc 30
      // 15: r5 = *(u16*)(r2 + 16); 16: r5 = be16(r5)
      // wait need r6 += 4 at 17! Let's re-number cleanly:
      // 12: r4 = r2
      // 13: r4 += 18
      // 14: if r4 > r3 goto drop (31)  off = +16 -> pc 31
      // 15: r5 = *(u16*)(r2 + 16)
      // 16: r5 = be16(r5)
      // 17: r6 += 4                    (L3 ptr now data+18)
      // 18: if r5 != 0x0800 goto drop (31) off = +12 -> pc 31
      // 19: r4 = r6
      // 20: r4 += 24                   (20 ipv4 + 4 l4 ports)
      // 21: if r4 > r3 goto drop (31)  off = +9 -> pc 31
      // 22: r7 = *(u8*)(r6 + 9)        (ipv4 proto)
      // 23: if r7 == 6 goto chk_port (26) off = +2 -> pc 26
      // 24: if r7 == 17 goto chk_port (26) off = +1 -> pc 26
      // 25: ja drop (31)               off = +5 -> pc 31
      // 26: r8 = *(u16*)(r6 + 22)      (dst port)
      // 27: r8 = be16(r8)
      // 28: if r8 == 443 goto pass (33) off = +4 -> pc 33
      // 29: if r8 == 80 goto pass (33)  off = +3 -> pc 33
      // 30: if r8 == 53 goto pass (33)  off = +2 -> pc 33
      // 31: r0 = XDP_DROP (1)
      // 32: exit
      // 33: r0 = XDP_PASS (2)
      // 34: exit
      emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)
      emit_insn(raw, n, OP_LDXW, 3u8, 1u8, 4i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 14i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 26i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 5u8, 2u8, 12i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 5u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, ALU64_MOV_X, 6u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 6u8, 0u8, 0i64, 14i64)
      emit_insn(raw, n, JMP_JEQ_K, 5u8, 0u8, 2i64, 33024i64)  // 0x8100
      emit_insn(raw, n, JMP_JEQ_K, 5u8, 0u8, 1i64, 34984i64)  // 0x88a8
      emit_insn(raw, n, JMP_JA_OP, 0u8, 0u8, 6i64, 0i64)      // -> pc 18
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 18i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 16i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 5u8, 2u8, 16i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 5u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, ALU64_ADD_K, 6u8, 0u8, 0i64, 4i64)
      emit_insn(raw, n, JMP_JNE_K, 5u8, 0u8, 12i64, 2048i64)
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 6u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 24i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 9i64, 0i64)
      emit_insn(raw, n, OP_LDXB, 7u8, 6u8, 9i64, 0i64)
      emit_insn(raw, n, JMP_JEQ_K, 7u8, 0u8, 2i64, 6i64)
      emit_insn(raw, n, JMP_JEQ_K, 7u8, 0u8, 1i64, 17i64)
      emit_insn(raw, n, JMP_JA_OP, 0u8, 0u8, 5i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 8u8, 6u8, 22i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 8u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JEQ_K, 8u8, 0u8, 4i64, 443i64)
      emit_insn(raw, n, JMP_JEQ_K, 8u8, 0u8, 3i64, 80i64)
      emit_insn(raw, n, JMP_JEQ_K, 8u8, 0u8, 2i64, 53i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 2i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 3usize {
      // Prog 3: xdp_syn_only (TCP SYN-only filter on ports 1..1023 or 8080)
      // 0: r2 = *(u32*)(r1 + 0)
      // 1: r3 = *(u32*)(r1 + 4)
      // 2: r4 = r2; 3: r4 += 54        (14 eth + 20 ipv4 + 20 tcp)
      // 4: if r4 > r3 goto drop (18)   off = +13 -> pc 18
      // 5: r5 = *(u16*)(r2 + 12); 6: r5 = be16(r5)
      // 7: if r5 != 0x0800 goto drop (18) off = +10 -> pc 18
      // 8: r5 = *(u8*)(r2 + 23)        (proto)
      // 9: if r5 != 6 goto drop (18)   off = +8 -> pc 18
      // 10: r6 = *(u8*)(r2 + 47)       (tcp flags)
      // 11: r6 &= 23                   (FIN|SYN|RST|ACK = 0x17)
      // 12: if r6 != 2 goto drop (18)  off = +5 -> pc 18
      // 13: r7 = *(u16*)(r2 + 36)      (tcp dst port)
      // 14: r7 = be16(r7)
      // 15: if r7 == 8080 goto pass (20) off = +4 -> pc 20
      // 16: if r7 == 0 goto drop (18)    off = +1 -> pc 18
      // 17: if r7 < 1024 goto pass (20)  off = +2 -> pc 20
      // 18: r0 = XDP_DROP (1)
      // 19: exit
      // 20: r0 = XDP_PASS (2)
      // 21: exit
      emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)
      emit_insn(raw, n, OP_LDXW, 3u8, 1u8, 4i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 54i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 13i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 5u8, 2u8, 12i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 5u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JNE_K, 5u8, 0u8, 10i64, 2048i64)
      emit_insn(raw, n, OP_LDXB, 5u8, 2u8, 23i64, 0i64)
      emit_insn(raw, n, JMP_JNE_K, 5u8, 0u8, 8i64, 6i64)
      emit_insn(raw, n, OP_LDXB, 6u8, 2u8, 47i64, 0i64)
      emit_insn(raw, n, ALU64_AND_K, 6u8, 0u8, 0i64, 23i64)
      emit_insn(raw, n, JMP_JNE_K, 6u8, 0u8, 5i64, 2i64)
      emit_insn(raw, n, OP_LDXH, 7u8, 2u8, 36i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 7u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JEQ_K, 7u8, 0u8, 4i64, 8080i64)
      emit_insn(raw, n, JMP_JEQ_K, 7u8, 0u8, 1i64, 0i64)
      emit_insn(raw, n, JMP_JLT_K, 7u8, 0u8, 2i64, 1024i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 2i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 4usize {
      // Prog 4: xdp_csum_helper (RFC 1071 IPv4 header checksum verify via CALL 28 csum_diff)
      // 0: r2 = *(u32*)(r1 + 0)
      // 1: r3 = *(u32*)(r1 + 4)
      // 2: r4 = r2; 3: r4 += 34
      // 4: if r4 > r3 goto drop (17)   off = +12 -> pc 17
      // 5: r5 = *(u16*)(r2 + 12); 6: r5 = be16(r5)
      // 7: if r5 != 0x0800 goto drop (17) off = +9 -> pc 17
      // 8: r1 = 0                      (from_ptr = NULL)
      // 9: r2 = 0                      (from_size = 0)
      // Wait: r2 holds data! Save data into r6 first!
      // 8: r6 = r2
      // 9: r6 += 14                    (to_ptr = ipv4 header)
      // 10: r1 = 0
      // 11: r2 = 0
      // 12: r3 = r6
      // 13: r4 = 20                    (to_size = 20 bytes)
      // 14: r5 = 0                     (seed = 0)
      // 15: call 28                    (csum_diff -> r0 = folded 16-bit one's complement sum)
      // 16: if r0 != 65535 goto drop (19) off = +2 -> pc 19
      // 17: r0 = XDP_PASS (2)
      // 18: exit
      // 19: r0 = XDP_DROP (1)
      // 20: exit
      emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)
      emit_insn(raw, n, OP_LDXW, 3u8, 1u8, 4i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 34i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 14i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 5u8, 2u8, 12i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 5u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JNE_K, 5u8, 0u8, 11i64, 2048i64)
      emit_insn(raw, n, ALU64_MOV_X, 6u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 6u8, 0u8, 0i64, 14i64)
      emit_insn(raw, n, ALU64_MOV_K, 1u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 2u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 3u8, 6u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 4u8, 0u8, 0i64, 20i64)
      emit_insn(raw, n, ALU64_MOV_K, 5u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_CALL_OP, 0u8, 0u8, 0i64, 28i64)
      emit_insn(raw, n, JMP_JNE_K, 0u8, 0u8, 2i64, 65535i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 2i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else {
      // Prog 5: xdp_stack_spill_map (stack pointer spill/reload + LD_IMM64 map_fd + CALL 1 + NULL check)
      // 0: r2 = *(u32*)(r1 + 0)
      // 1: r3 = *(u32*)(r1 + 4)
      // 2: r4 = r2; 3: r4 += 38         (14 eth + 20 ipv4 + 4 l4)
      // 4: if r4 > r3 goto drop (27)    off = +22 -> pc 27
      // 5: r5 = *(u16*)(r2 + 12); 6: r5 = be16(r5)
      // 7: if r5 != 0x0800 goto drop (27) off = +19 -> pc 27
      // 8: *(u64*)(r10 - 8) = r2        (spill PTR_TO_PACKET with range>=38!)
      // 9: *(u64*)(r10 - 16) = r3       (spill PTR_TO_PACKET_END)
      // 10: r6 = *(u8*)(r2 + 29)        (src ip byte 3)
      // 11: r6 &= 63                    (key in 0..63)
      // 12: *(u32*)(r10 - 24) = r6      (store 4-byte map key on stack)
      // 13-14: ld_imm64 r1, map_fd=0    (2 slots!)
      // 15: r2 = r10; 16: r2 += -24     (key ptr)
      // 17: call 1                      (map_lookup_elem -> r0 = PTR_TO_MAP_VALUE_OR_NULL)
      // 18: if r0 == 0 goto drop (27)   off = +8 -> pc 27
      // 19: r7 = *(u32*)(r0 + 0)        (policy: 1=allow, 0=block)
      // 20: if r7 == 0 goto drop (27)   off = +6 -> pc 27
      // 21: r2 = *(u64*)(r10 - 8)       (reload spilled PTR_TO_PACKET with range>=38!)
      // 22: r8 = *(u16*)(r2 + 36)       (dst port)
      // 23: r8 = be16(r8)
      // 24: if r8 == 0 goto drop (27)   off = +2 -> pc 27
      // 25: r0 = XDP_PASS (2)
      // 26: exit
      // 27: r0 = XDP_DROP (1)
      // 28: exit
      emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)
      emit_insn(raw, n, OP_LDXW, 3u8, 1u8, 4i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 38i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 22i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 5u8, 2u8, 12i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 5u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JNE_K, 5u8, 0u8, 19i64, 2048i64)
      emit_insn(raw, n, OP_STXDW, 10u8, 2u8, -8i64, 0i64)
      emit_insn(raw, n, OP_STXDW, 10u8, 3u8, -16i64, 0i64)
      emit_insn(raw, n, OP_LDXB, 6u8, 2u8, 29i64, 0i64)
      emit_insn(raw, n, ALU64_AND_K, 6u8, 0u8, 0i64, 63i64)
      emit_insn(raw, n, OP_STXW, 10u8, 6u8, -24i64, 0i64)
      emit_imm64(raw, n, 1u8, 1u8, 0u64)
      emit_insn(raw, n, ALU64_MOV_X, 2u8, 10u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 2u8, 0u8, 0i64, -24i64)
      emit_insn(raw, n, JMP_CALL_OP, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_JEQ_K, 0u8, 0u8, 8i64, 0i64)
      emit_insn(raw, n, OP_LDXW, 7u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_JEQ_K, 7u8, 0u8, 6i64, 0i64)
      emit_insn(raw, n, OP_LDXDW, 2u8, 10u8, -8i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 8u8, 2u8, 36i64, 0i64)
      emit_insn(raw, n, ALU32_END_BE, 8u8, 0u8, 0i64, 16i64)
      emit_insn(raw, n, JMP_JEQ_K, 8u8, 0u8, 2i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 2i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    }

    n[0usize] * 8usize
  }
}

// ============================================================================
// 6. 21 Unsafe Verifier Negative Controls (Every Security Class Rejected!)
// ============================================================================

fn build_neg_prog(id: usize, raw: &mut [u8], exp_err: &mut [i32]) -> usize
requires exp_err.len() >= 1usize
{
  region nr {
    let mut n = alloc<usize>(1usize) in nr
    n[0usize] = 0usize

    if id == 0usize {
      // Uninit reg read: r0 = r2; exit
      exp_err[0usize] = ERR_UNINIT_REG
      emit_insn(raw, n, ALU64_MOV_X, 0u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 1usize {
      // Write to read-only r10: r10 += 8; r0 = 0; exit
      exp_err[0usize] = ERR_WRITE_R10
      emit_insn(raw, n, ALU64_ADD_K, 10u8, 0u8, 0i64, 8i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 2usize {
      // Invalid register > 10: r11 = 1; r0 = 0; exit
      exp_err[0usize] = ERR_INVALID_REG
      emit_insn(raw, n, ALU64_MOV_K, 11u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 3usize {
      // Invalid opcode 0xfe
      exp_err[0usize] = ERR_INVALID_OPCODE
      emit_insn(raw, n, 254u8, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 4usize {
      // Back-edge unbounded loop: r0 = 0; L: r0 += 1; if r0 < 100 goto L; exit
      exp_err[0usize] = ERR_UNBOUNDED_LOOP
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_JLT_K, 0u8, 0u8, -2i64, 100i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 5usize {
      // Fallthrough past end (no EXIT)
      exp_err[0usize] = ERR_FALLTHROUGH_END
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 2i64)
    } else if id == 6usize {
      // Jump out of bounds
      exp_err[0usize] = ERR_JUMP_OOB
      emit_insn(raw, n, JMP_JA_OP, 0u8, 0u8, 10i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 7usize {
      // Unreachable dead instruction after EXIT
      exp_err[0usize] = ERR_UNREACHABLE_INSN
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 2i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 8usize {
      // Stack OOB underflow: *(u64*)(r10 - 520) = 1
      exp_err[0usize] = ERR_STACK_OOB
      emit_insn(raw, n, OP_STDW, 10u8, 0u8, -520i64, 1i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 9usize {
      // Stack OOB overflow: *(u32*)(r10 + 0) = 1
      exp_err[0usize] = ERR_STACK_OOB
      emit_insn(raw, n, OP_STW, 10u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 10usize {
      // Uninitialized stack read: r0 = *(u64*)(r10 - 8); exit
      exp_err[0usize] = ERR_UNINIT_STACK_READ
      emit_insn(raw, n, OP_LDXDW, 0u8, 10u8, -8i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 11usize {
      // Unchecked packet read without data_end guard
      exp_err[0usize] = ERR_UNCHECKED_PKT_ACCESS
      emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)
      emit_insn(raw, n, OP_LDXB, 0u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 12usize {
      // Partial packet bounds: checks 14 bytes, reads bytes 14..16!
      exp_err[0usize] = ERR_UNCHECKED_PKT_ACCESS
      emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)
      emit_insn(raw, n, OP_LDXW, 3u8, 1u8, 4i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 14i64)
      emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 2i64, 0i64)
      emit_insn(raw, n, OP_LDXH, 0u8, 2u8, 14i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 13usize {
      // Static division by constant 0
      exp_err[0usize] = ERR_DIV_BY_ZERO
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 42i64)
      emit_insn(raw, n, ALU64_DIV_K, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 14usize {
      // Static division by known-zero register
      exp_err[0usize] = ERR_DIV_BY_ZERO
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 42i64)
      emit_insn(raw, n, ALU64_MOV_K, 2u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_DIV_X, 0u8, 2u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 15usize {
      // Unmasked 64-bit shift >= 64
      exp_err[0usize] = ERR_INVALID_SHIFT
      emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, ALU64_LSH_K, 0u8, 0u8, 0i64, 64i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 16usize {
      // Unmasked 32-bit shift >= 32
      exp_err[0usize] = ERR_INVALID_SHIFT
      emit_insn(raw, n, ALU32_MOV_K, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, ALU32_RSH_K, 0u8, 0u8, 0i64, 32i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 17usize {
      // Invalid helper ID 999
      exp_err[0usize] = ERR_INVALID_HELPER
      emit_insn(raw, n, JMP_CALL_OP, 0u8, 0u8, 0i64, 999i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 18usize {
      // Uninitialized r0 at EXIT
      exp_err[0usize] = ERR_UNINIT_R0_EXIT
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else if id == 19usize {
      // Dereference map_lookup_elem result without NULL check
      exp_err[0usize] = ERR_NULL_MAP_DEREF
      emit_insn(raw, n, OP_STW, 10u8, 0u8, -4i64, 0i64)
      emit_imm64(raw, n, 1u8, 1u8, 0u64)
      emit_insn(raw, n, ALU64_MOV_X, 2u8, 10u8, 0i64, 0i64)
      emit_insn(raw, n, ALU64_ADD_K, 2u8, 0u8, 0i64, -4i64)
      emit_insn(raw, n, JMP_CALL_OP, 0u8, 0u8, 0i64, 1i64)
      emit_insn(raw, n, OP_LDXW, 0u8, 0u8, 0i64, 0i64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    } else {
      // Jump into second 8-byte slot of 16-byte LD_IMM64
      exp_err[0usize] = ERR_JUMP_MID_IMM64
      emit_insn(raw, n, JMP_JA_OP, 0u8, 0u8, 1i64, 0i64)
      emit_imm64(raw, n, 0u8, 0u8, 42u64)
      emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    }

    n[0usize] * 8usize
  }
}

// ============================================================================
// 7. Realistic Deterministic Packet Ring & Map Initialization
// ============================================================================

fn init_default_maps(maps: &mut [u8]) -> () {
  for k in 0usize..(TOTAL_MAP_BYTES / 4usize) { store_le32(maps, k * 4usize, 0u32) }
  // Map 0: IP policy table (64 entries, u32 policy at offset 0: allow even keys & key%5!=0)
  for k in 0usize..MAP_ENTRIES {
    let allow: u64 = if ((k & 1usize) == 0usize) && ((k % 5usize) != 0usize) { 1u64 } else { 0u64 }
    let base: usize = k * MAP_VAL_SIZE
    store_le32(maps, base, allow as u32)
    store_le32(maps, base + 8usize, ((k as u64) * 100u64) as u32)
    store_le32(maps, base + 12usize, (((k as u64) * 100u64) >> 32u64) as u32)
  }
}

fn ipv4_header_csum_le(pkt: &[u8], ip_off: usize) -> u16 {
  let mut sum: u64 = 0u64
  for i in 0usize..10usize {
    if i == 5usize { continue }
    let w: u64 = (pkt[ip_off + i * 2usize] as u64) | ((pkt[ip_off + i * 2usize + 1usize] as u64) << 8u64)
    sum = sum + w
  }
  while (sum >> 16u64) != 0u64 {
    sum = (sum & 65535u64) + (sum >> 16u64)
  }
  ((sum ^ 65535u64) & 65535u64) as u16
}

fn write_be16(buf: &mut [u8], off: usize, val: u16) -> () {
  buf[off] = ((val >> 8u16) & 255u16) as u8
  buf[off + 1usize] = (val & 255u16) as u8
}

// Build a single realistic Ethernet/VLAN/IPv4/L4 packet into dst[off..off+len].
fn build_sample_packet(
  dst: &mut [u8], off: usize,
  vlan_tpid: u16, ver_ihl: u8, ttl: u8, proto: u8,
  src_last: u8, sport: u16, dport: u16, tcp_flags: u8,
  corrupt_csum: bool, bad_totlen: bool, trunc_len: usize
) -> usize {
  for k in 0usize..(RING_STRIDE / 4usize) { store_le32(dst, off + k * 4usize, 0u32) }
  // Dst MAC + Src MAC
  dst[off + 0usize] = 2u8; dst[off + 5usize] = 1u8
  dst[off + 6usize] = 2u8; dst[off + 11usize] = src_last

  let mut ip_off: usize = 14usize
  if vlan_tpid != 0u16 {
    write_be16(dst, off + 12usize, vlan_tpid)
    write_be16(dst, off + 14usize, 100u16)  // VLAN ID 100
    write_be16(dst, off + 16usize, 2048u16) // 0x0800 IPv4
    ip_off = 18usize
  } else {
    write_be16(dst, off + 12usize, 2048u16) // 0x0800 IPv4
  }

  let ihl_bytes: usize = ((ver_ihl & 15u8) as usize) * 4usize
  let ip_hdr_len: usize = if ihl_bytes < 20usize { 20usize } else if ihl_bytes > 40usize { 40usize } else { ihl_bytes }
  let l4_len: usize = if proto == 6u8 { 20usize } else { 8usize }
  let tot_len: u16 = if bad_totlen { 12u16 } else { (ip_hdr_len + l4_len + 16usize) as u16 }

  dst[off + ip_off + 0usize] = ver_ihl
  dst[off + ip_off + 1usize] = 0u8
  write_be16(dst, off + ip_off + 2usize, tot_len)
  write_be16(dst, off + ip_off + 4usize, 4660u16)
  write_be16(dst, off + ip_off + 6usize, 16384u16)
  dst[off + ip_off + 8usize] = ttl
  dst[off + ip_off + 9usize] = proto
  // src IP 10.0.0.<src_last>, dst IP 192.168.1.1
  dst[off + ip_off + 12usize] = 10u8
  dst[off + ip_off + 15usize] = src_last
  dst[off + ip_off + 16usize] = 192u8
  dst[off + ip_off + 17usize] = 168u8
  dst[off + ip_off + 18usize] = 1u8
  dst[off + ip_off + 19usize] = 1u8

  let mut csum: u16 = ipv4_header_csum_le(dst, off + ip_off)
  if corrupt_csum { csum = csum ^ 1u16 }
  dst[off + ip_off + 10usize] = (csum & 255u16) as u8
  dst[off + ip_off + 11usize] = ((csum >> 8u16) & 255u16) as u8

  let l4_off: usize = ip_off + ip_hdr_len
  write_be16(dst, off + l4_off + 0usize, sport)
  write_be16(dst, off + l4_off + 2usize, dport)
  if proto == 6u8 {
    dst[off + l4_off + 12usize] = 80u8  // data offset = 5 (20 B)
    dst[off + l4_off + 13usize] = tcp_flags
  } else {
    write_be16(dst, off + l4_off + 4usize, 24u16)
  }

  let full_len: usize = l4_off + l4_len + 16usize
  if trunc_len > 0usize && trunc_len < full_len { return trunc_len }
  full_len
}

fn build_packet_ring(ring_buf: &mut [u8], ring_lens: &mut [usize]) -> () {
  for i in 0usize..RING_PKTS {
    let h: u64 = splitmix64(wrapping_add(i as u64, 918273645u64))
    let kind: u64 = h & 15u64
    let src_last: u8 = ((h >> 8u64) & 63u64) as u8
    let sport: u16 = (1024u64 + ((h >> 16u64) & 32767u64)) as u16
    let off: usize = i * RING_STRIDE
    let mut plen: usize = 0usize
    if kind == 0u64 || kind == 1u64 {
      // Valid IPv4 TCP:443 SYN
      plen = build_sample_packet(ring_buf, off, 0u16, 69u8, 64u8, 6u8, src_last, sport, 443u16, 2u8, false, false, 0usize)
    } else if kind == 2u64 || kind == 3u64 {
      // Valid IPv4 UDP:53
      plen = build_sample_packet(ring_buf, off, 0u16, 69u8, 64u8, 17u8, src_last, sport, 53u16, 0u8, false, false, 0usize)
    } else if kind == 4u64 {
      // Valid IPv4 TCP:80 ACK
      plen = build_sample_packet(ring_buf, off, 0u16, 69u8, 64u8, 6u8, src_last, sport, 80u16, 16u8, false, false, 0usize)
    } else if kind == 5u64 {
      // Variable-IHL (24 B) IPv4 TCP:443
      plen = build_sample_packet(ring_buf, off, 0u16, 70u8, 64u8, 6u8, src_last, sport, 443u16, 2u8, false, false, 0usize)
    } else if kind == 6u64 {
      // 802.1Q VLAN IPv4 TCP:443
      plen = build_sample_packet(ring_buf, off, 33024u16, 69u8, 64u8, 6u8, src_last, sport, 443u16, 2u8, false, false, 0usize)
    } else if kind == 7u64 {
      // 802.1ad QinQ IPv4 UDP:53
      plen = build_sample_packet(ring_buf, off, 34984u16, 69u8, 64u8, 17u8, src_last, sport, 53u16, 0u8, false, false, 0usize)
    } else if kind == 8u64 {
      // Valid IPv4 TCP:8080 SYN-only
      plen = build_sample_packet(ring_buf, off, 0u16, 69u8, 64u8, 6u8, src_last, sport, 8080u16, 2u8, false, false, 0usize)
    } else if kind == 9u64 {
      // IPv4 TCP:2222 SYN+ACK (dropped by SYN-only and TCP443)
      plen = build_sample_packet(ring_buf, off, 0u16, 69u8, 64u8, 6u8, src_last, sport, 2222u16, 18u8, false, false, 0usize)
    } else if kind == 10u64 {
      // Malformed IPv4: TTL=0
      plen = build_sample_packet(ring_buf, off, 0u16, 69u8, 0u8, 6u8, src_last, sport, 443u16, 2u8, false, false, 0usize)
    } else if kind == 11u64 {
      // Malformed IPv4: bad version (0x65)
      plen = build_sample_packet(ring_buf, off, 0u16, 101u8, 64u8, 6u8, src_last, sport, 443u16, 2u8, false, false, 0usize)
    } else if kind == 12u64 {
      // Malformed IPv4: tot_len < ihl
      plen = build_sample_packet(ring_buf, off, 0u16, 69u8, 64u8, 6u8, src_last, sport, 443u16, 2u8, false, true, 0usize)
    } else if kind == 13u64 {
      // Corrupted IPv4 checksum
      plen = build_sample_packet(ring_buf, off, 0u16, 69u8, 64u8, 6u8, src_last, sport, 443u16, 2u8, true, false, 0usize)
    } else if kind == 14u64 {
      // Truncated runt frame (18 bytes)
      plen = build_sample_packet(ring_buf, off, 0u16, 69u8, 64u8, 6u8, src_last, sport, 443u16, 2u8, false, false, 18usize)
    } else {
      // 802.1Q VLAN TCP:9999 (dropped port)
      plen = build_sample_packet(ring_buf, off, 33024u16, 69u8, 64u8, 6u8, src_last, sport, 9999u16, 2u8, false, false, 0usize)
    }
    ring_lens[i] = plen
  }
}

// ============================================================================
// 8. Comprehensive 38-Case Selftest (ALU64/32, JMP, LDX/STX, Corpus, 21 Negs)
// ============================================================================

fn run_single_verified(
  raw: &[u8], raw_len: usize,
  pkt: &[u8], pkt_len: usize, ifindex: u64,
  maps: &mut [u8],
  out_rc: &mut [i32], out_val: &mut [u64]
) -> () {
  region tr {
    let mut words = alloc<u64>(MAX_INSNS) in tr
    let mut meta = alloc<u64>(4usize) in tr
    let vrc: i32 = verify_ebpf_bytecode(raw, raw_len, words, meta)
    out_rc[0usize] = vrc
    if vrc != VERIFY_OK {
      out_val[0usize] = 0u64
      return
    }
    let mut regs = alloc<u64>(16usize) in tr
    let mut stack = alloc<u8>(STACK_SIZE) in tr
    let mut insns = alloc<u64>(1usize) in tr
    for i in 0usize..16usize { regs[i] = 0u64 }
    for i in 0usize..STACK_SIZE { stack[i] = 0u8 }
    out_val[0usize] = ebpf_exec(words, 0usize, meta[0usize] as usize, pkt, 0usize, pkt_len, ifindex, maps, regs, stack, insns)
  }
}

fn run_selftest(color: bool) -> i32 {
  region sr {
    let mut raw = alloc<u8>(MAX_BYTECODE_BYTES) in sr
    let mut n = alloc<usize>(1usize) in sr
    let mut pkt = alloc<u8>(RING_STRIDE) in sr
    let mut maps = alloc<u8>(TOTAL_MAP_BYTES) in sr
    let mut rc_box = alloc<i32>(1usize) in sr
    let mut val_box = alloc<u64>(1usize) in sr
    let mut exp_err = alloc<i32>(1usize) in sr
    init_default_maps(maps)

    let mut passed: u64 = 0u64
    let mut failed: u64 = 0u64
    let mut dig: u64 = fnv1a_init()

    // Case 1: ALU64 ADD/SUB/MUL/OR/AND/XOR/LSH/RSH/ARSH/NEG
    n[0usize] = 0usize
    emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 100i64)
    emit_insn(raw, n, ALU64_ADD_K, 0u8, 0u8, 0i64, 50i64)    // 150
    emit_insn(raw, n, ALU64_SUB_K, 0u8, 0u8, 0i64, 20i64)    // 130
    emit_insn(raw, n, ALU64_MUL_K, 0u8, 0u8, 0i64, 3i64)     // 390
    emit_insn(raw, n, ALU64_XOR_K, 0u8, 0u8, 0i64, 255i64)   // 390^255 = 377
    emit_insn(raw, n, ALU64_LSH_K, 0u8, 0u8, 0i64, 2i64)     // 1508
    emit_insn(raw, n, ALU64_RSH_K, 0u8, 0u8, 0i64, 1i64)     // 754
    emit_insn(raw, n, ALU64_MOV_K, 2u8, 0u8, 0i64, -16i64)
    emit_insn(raw, n, ALU64_ARSH_K, 2u8, 0u8, 0i64, 2i64)    // -4
    emit_insn(raw, n, ALU64_NEG, 2u8, 0u8, 0i64, 0i64)       // +4
    emit_insn(raw, n, ALU64_ADD_X, 0u8, 2u8, 0i64, 0i64)     // 758
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    run_single_verified(raw, n[0usize] * 8usize, pkt, 0usize, 0u64, maps, rc_box, val_box)
    if rc_box[0usize] == VERIFY_OK && val_box[0usize] == 758u64 { passed = passed + 1u64; dig = fnv1a_u64(dig, val_box[0usize]) } else { failed = failed + 1u64 }

    // Case 2: ALU64 SDIV / SMOD signed semantics + RFC 9669 INT64_MIN / -1
    n[0usize] = 0usize
    emit_insn(raw, n, ALU64_MOV_K, 2u8, 0u8, 0i64, -7i64)
    emit_insn(raw, n, ALU64_DIV_K, 2u8, 0u8, 1i64, 2i64)     // -3
    emit_insn(raw, n, ALU64_MOV_K, 3u8, 0u8, 0i64, -7i64)
    emit_insn(raw, n, ALU64_MOD_K, 3u8, 0u8, 1i64, 2i64)     // -1
    emit_insn(raw, n, ALU64_ADD_X, 2u8, 3u8, 0i64, 0i64)     // -4
    emit_imm64(raw, n, 4u8, 0u8, SIGN64)
    emit_insn(raw, n, ALU64_DIV_K, 4u8, 0u8, 1i64, -1i64)    // SIGN64 (no trap!)
    emit_imm64(raw, n, 5u8, 0u8, SIGN64)
    emit_insn(raw, n, ALU64_MOD_K, 5u8, 0u8, 1i64, -1i64)    // 0
    emit_insn(raw, n, ALU64_RSH_K, 4u8, 0u8, 0i64, 63i64)    // 1
    emit_insn(raw, n, ALU64_ADD_X, 4u8, 5u8, 0i64, 0i64)     // 1
    emit_insn(raw, n, ALU64_NEG, 2u8, 0u8, 0i64, 0i64)       // 4
    emit_insn(raw, n, ALU64_ADD_X, 4u8, 2u8, 0i64, 0i64)     // 5
    emit_insn(raw, n, ALU64_MOV_X, 0u8, 4u8, 0i64, 0i64)
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    run_single_verified(raw, n[0usize] * 8usize, pkt, 0usize, 0u64, maps, rc_box, val_box)
    if rc_box[0usize] == VERIFY_OK && val_box[0usize] == 5u64 { passed = passed + 1u64; dig = fnv1a_u64(dig, val_box[0usize]) } else { failed = failed + 1u64 }

    // Case 3: RFC 9669 runtime DIV_X / SDIV_X by 0 -> 0, MOD_X / SMOD_X by 0 -> dst
    // Load zero divisor from packet byte so verifier sees scalar [0, 255] (not provably 0)
    pkt[0usize] = 0u8
    n[0usize] = 0usize
    emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)         // 0
    emit_insn(raw, n, OP_LDXW, 3u8, 1u8, 4i64, 0i64)         // 1
    emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)     // 2
    emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 1i64)     // 3
    emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 12i64, 0i64)      // 4 -> pc 17 (drop)
    emit_insn(raw, n, OP_LDXB, 5u8, 2u8, 0i64, 0i64)         // 5: r5 = 0 at runtime
    emit_insn(raw, n, ALU64_MOV_K, 6u8, 0u8, 0i64, 99i64)    // 6
    emit_insn(raw, n, ALU64_DIV_X, 6u8, 5u8, 0i64, 0i64)     // 7: 99 / 0 = 0
    emit_insn(raw, n, ALU64_MOV_K, 7u8, 0u8, 0i64, 77i64)    // 8
    emit_insn(raw, n, ALU64_MOD_X, 7u8, 5u8, 0i64, 0i64)     // 9: 77 % 0 = 77
    emit_imm64(raw, n, 8u8, 0u8, 4294967296u64 + 55u64)      // 10-11: upper bits non-zero!
    emit_insn(raw, n, ALU32_MOD_X, 8u8, 5u8, 0i64, 0i64)     // 12: ALU32 mod by 0 -> 55 (upper zeroed!)
    emit_insn(raw, n, ALU64_ADD_X, 6u8, 7u8, 0i64, 0i64)     // 13: 77
    emit_insn(raw, n, ALU64_ADD_X, 6u8, 8u8, 0i64, 0i64)     // 14: 132
    emit_insn(raw, n, ALU64_MOV_X, 0u8, 6u8, 0i64, 0i64)     // 15
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)     // 16
    emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 0i64)     // 17
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)     // 18
    run_single_verified(raw, n[0usize] * 8usize, pkt, 1usize, 0u64, maps, rc_box, val_box)
    if rc_box[0usize] == VERIFY_OK && val_box[0usize] == 132u64 { passed = passed + 1u64; dig = fnv1a_u64(dig, val_box[0usize]) } else { failed = failed + 1u64 }

    // Case 4: ALU32 zero-extension of upper 32 bits + MOVSX (8/16/32)
    n[0usize] = 0usize
    emit_imm64(raw, n, 2u8, 0u8, 18446744073709551615u64)    // 0xffffffffffffffff
    emit_insn(raw, n, ALU32_ADD_K, 2u8, 0u8, 0i64, 2i64)     // wraps 32-bit -> 1, upper 32 zeroed!
    emit_insn(raw, n, ALU64_MOV_K, 3u8, 0u8, 0i64, 254i64)   // 0xfe
    emit_insn(raw, n, ALU64_MOV_X, 4u8, 3u8, 8i64, 0i64)     // MOVSX8 -> -2
    emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 10i64)    // +8
    emit_insn(raw, n, ALU32_MOV_X, 5u8, 3u8, 8i64, 0i64)     // MOVSX32-8 -> 0xfffffffe
    emit_insn(raw, n, ALU32_ADD_K, 5u8, 0u8, 0i64, 5i64)     // 3
    emit_insn(raw, n, ALU64_ADD_X, 2u8, 4u8, 0i64, 0i64)     // 9
    emit_insn(raw, n, ALU64_ADD_X, 2u8, 5u8, 0i64, 0i64)     // 12
    emit_insn(raw, n, ALU64_MOV_X, 0u8, 2u8, 0i64, 0i64)
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    run_single_verified(raw, n[0usize] * 8usize, pkt, 0usize, 0u64, maps, rc_box, val_box)
    if rc_box[0usize] == VERIFY_OK && val_box[0usize] == 12u64 { passed = passed + 1u64; dig = fnv1a_u64(dig, val_box[0usize]) } else { failed = failed + 1u64 }

    // Case 5: Endianness END_LE / END_BE / BSWAP (16, 32, 64)
    n[0usize] = 0usize
    emit_imm64(raw, n, 2u8, 0u8, 81985529216486895u64)       // 0x0123456789abcdef
    emit_insn(raw, n, ALU32_END_BE, 2u8, 0u8, 0i64, 16i64)   // 0xefcd = 61389
    emit_insn(raw, n, ALU32_END_LE, 2u8, 0u8, 0i64, 16i64)   // 0xefcd
    emit_imm64(raw, n, 3u8, 0u8, 305419896u64)               // 0x12345678
    emit_insn(raw, n, ALU32_END_BE, 3u8, 0u8, 0i64, 32i64)   // 0x78563412
    emit_imm64(raw, n, 4u8, 0u8, 81985529216486895u64)
    emit_insn(raw, n, ALU64_BSWAP, 4u8, 0u8, 0i64, 64i64)    // 0xefcdab8967452301
    emit_insn(raw, n, ALU64_XOR_X, 4u8, 3u8, 0i64, 0i64)
    emit_insn(raw, n, ALU64_XOR_X, 4u8, 2u8, 0i64, 0i64)
    emit_insn(raw, n, ALU64_MOV_X, 0u8, 4u8, 0i64, 0i64)
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    run_single_verified(raw, n[0usize] * 8usize, pkt, 0usize, 0u64, maps, rc_box, val_box)
    let exp_end: u64 = bswap64(81985529216486895u64) ^ bswap32(305419896u64) ^ bswap16(81985529216486895u64)
    if rc_box[0usize] == VERIFY_OK && val_box[0usize] == exp_end { passed = passed + 1u64; dig = fnv1a_u64(dig, val_box[0usize]) } else { failed = failed + 1u64 }

    // Case 6: JMP / JMP32 signed & unsigned + JA32 + JSET (all blocks reachable in CFG!)
    n[0usize] = 0usize
    emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 0i64)     // 0
    emit_insn(raw, n, ALU64_MOV_K, 2u8, 0u8, 0i64, -5i64)    // 1
    emit_insn(raw, n, JMP_JSLT_K, 2u8, 0u8, 1i64, 0i64)      // 2: taken (-5 < 0) -> 4
    emit_insn(raw, n, ALU64_ADD_K, 0u8, 0u8, 0i64, 100i64)   // 3: skipped
    emit_insn(raw, n, JMP_JGT_K, 2u8, 0u8, 1i64, 1000i64)    // 4: taken (unsigned -5 > 1000) -> 6
    emit_insn(raw, n, ALU64_ADD_K, 0u8, 0u8, 0i64, 200i64)   // 5: skipped
    emit_insn(raw, n, ALU64_MOV_K, 3u8, 0u8, 0i64, 10i64)    // 6
    emit_insn(raw, n, JMP_JSET_K, 3u8, 0u8, 2i64, 2i64)      // 7: taken (10 & 2 != 0) -> 10
    emit_insn(raw, n, ALU64_ADD_K, 0u8, 0u8, 0i64, 300i64)   // 8: skipped
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)     // 9: exit on not-taken
    emit_insn(raw, n, JMP32_JA_OP, 0u8, 0u8, 0i64, 0i64)     // 10: JA32 +0 -> 11
    emit_insn(raw, n, ALU64_ADD_K, 0u8, 0u8, 0i64, 77i64)    // 11: 77
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)     // 12
    run_single_verified(raw, n[0usize] * 8usize, pkt, 0usize, 0u64, maps, rc_box, val_box)
    if rc_box[0usize] == VERIFY_OK && val_box[0usize] == 77u64 { passed = passed + 1u64; dig = fnv1a_u64(dig, val_box[0usize]) } else { failed = failed + 1u64 }

    // Case 7: Stack B/H/W/DW store/load + LDXSB/LDXSH/LDXSW + pointer spill/reload
    n[0usize] = 0usize
    emit_insn(raw, n, OP_STB, 10u8, 0u8, -1i64, 250i64)      // 0xfa (-6 signed)
    emit_insn(raw, n, OP_STH, 10u8, 0u8, -4i64, 65530i64)    // -6 signed
    emit_insn(raw, n, OP_STW, 10u8, 0u8, -8i64, -10i64)
    emit_insn(raw, n, OP_STDW, 10u8, 0u8, -16i64, 1000i64)
    emit_insn(raw, n, OP_LDXSB, 2u8, 10u8, -1i64, 0i64)      // -6
    emit_insn(raw, n, OP_LDXSH, 3u8, 10u8, -4i64, 0i64)      // -6
    emit_insn(raw, n, OP_LDXSW, 4u8, 10u8, -8i64, 0i64)      // -10
    emit_insn(raw, n, OP_LDXDW, 5u8, 10u8, -16i64, 0i64)     // 1000
    emit_insn(raw, n, ALU64_ADD_X, 5u8, 2u8, 0i64, 0i64)     // 994
    emit_insn(raw, n, ALU64_ADD_X, 5u8, 3u8, 0i64, 0i64)     // 988
    emit_insn(raw, n, ALU64_ADD_X, 5u8, 4u8, 0i64, 0i64)     // 978
    emit_insn(raw, n, ALU64_MOV_X, 0u8, 5u8, 0i64, 0i64)
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    run_single_verified(raw, n[0usize] * 8usize, pkt, 0usize, 0u64, maps, rc_box, val_box)
    if rc_box[0usize] == VERIFY_OK && val_box[0usize] == 978u64 { passed = passed + 1u64; dig = fnv1a_u64(dig, val_box[0usize]) } else { failed = failed + 1u64 }

    // Case 8: Helper tail_call stub + ingress_ifindex CTX read
    n[0usize] = 0usize
    emit_insn(raw, n, OP_LDXW, 6u8, 1u8, 12i64, 0i64)        // ifindex
    emit_imm64(raw, n, 2u8, 1u8, 0u64)                       // map_fd=0
    emit_insn(raw, n, ALU64_MOV_K, 3u8, 0u8, 0i64, 0i64)     // index=0
    emit_insn(raw, n, JMP_CALL_OP, 0u8, 0u8, 0i64, 12i64)    // tail_call stub -> 0
    emit_insn(raw, n, ALU64_ADD_X, 0u8, 6u8, 0i64, 0i64)     // ifindex
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    run_single_verified(raw, n[0usize] * 8usize, pkt, 0usize, 17u64, maps, rc_box, val_box)
    if rc_box[0usize] == VERIFY_OK && val_box[0usize] == 17u64 { passed = passed + 1u64; dig = fnv1a_u64(dig, val_box[0usize]) } else { failed = failed + 1u64 }

    // Cases 9..17: All 6 Built-in Verified XDP Packet Filters on targeted PASS + DROP packets
    // 9: xdp_drop_malformed_ipv4 -> PASS on valid IPv4, DROP on TTL=0
    let p0_len: usize = build_corpus_prog(0usize, raw)
    let pl_good: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 6u8, 2u8, 12345u16, 443u16, 2u8, false, false, 0usize)
    run_single_verified(raw, p0_len, pkt, pl_good, 1u64, maps, rc_box, val_box)
    let ok9a: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_PASS
    let pl_bad_ttl: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 0u8, 6u8, 2u8, 12345u16, 443u16, 2u8, false, false, 0usize)
    run_single_verified(raw, p0_len, pkt, pl_bad_ttl, 1u64, maps, rc_box, val_box)
    let ok9b: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_DROP
    if ok9a && ok9b { passed = passed + 1u64; dig = fnv1a_u64(dig, 901u64) } else { failed = failed + 1u64 }

    // 10: xdp_allow_tcp443_udp53 -> PASS on var-IHL TCP:443 & UDP:53, DROP on TCP:80
    let p1_len: usize = build_corpus_prog(1usize, raw)
    let pl_vi: usize = build_sample_packet(pkt, 0usize, 0u16, 70u8, 64u8, 6u8, 2u8, 12345u16, 443u16, 2u8, false, false, 0usize)
    run_single_verified(raw, p1_len, pkt, pl_vi, 1u64, maps, rc_box, val_box)
    let ok10a: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_PASS
    let pl_udp53: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 17u8, 2u8, 5555u16, 53u16, 0u8, false, false, 0usize)
    run_single_verified(raw, p1_len, pkt, pl_udp53, 1u64, maps, rc_box, val_box)
    let ok10b: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_PASS
    let pl_tcp80: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 6u8, 2u8, 5555u16, 80u16, 16u8, false, false, 0usize)
    run_single_verified(raw, p1_len, pkt, pl_tcp80, 1u64, maps, rc_box, val_box)
    let ok10c: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_DROP
    if ok10a && ok10b && ok10c { passed = passed + 1u64; dig = fnv1a_u64(dig, 1001u64) } else { failed = failed + 1u64 }

    // 11: xdp_vlan_l4_filter -> PASS on 802.1Q TCP:443 & 802.1ad UDP:53, DROP on VLAN port 9999
    let p2_len: usize = build_corpus_prog(2usize, raw)
    let pl_vq: usize = build_sample_packet(pkt, 0usize, 33024u16, 69u8, 64u8, 6u8, 2u8, 5555u16, 443u16, 2u8, false, false, 0usize)
    run_single_verified(raw, p2_len, pkt, pl_vq, 1u64, maps, rc_box, val_box)
    let ok11a: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_PASS
    let pl_vad: usize = build_sample_packet(pkt, 0usize, 34984u16, 69u8, 64u8, 17u8, 2u8, 5555u16, 53u16, 0u8, false, false, 0usize)
    run_single_verified(raw, p2_len, pkt, pl_vad, 1u64, maps, rc_box, val_box)
    let ok11b: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_PASS
    let pl_vdrop: usize = build_sample_packet(pkt, 0usize, 33024u16, 69u8, 64u8, 6u8, 2u8, 5555u16, 9999u16, 2u8, false, false, 0usize)
    run_single_verified(raw, p2_len, pkt, pl_vdrop, 1u64, maps, rc_box, val_box)
    let ok11c: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_DROP
    if ok11a && ok11b && ok11c { passed = passed + 1u64; dig = fnv1a_u64(dig, 1101u64) } else { failed = failed + 1u64 }

    // 12: xdp_syn_only -> PASS on SYN port 443 & 8080, DROP on SYN+ACK
    let p3_len: usize = build_corpus_prog(3usize, raw)
    let pl_syn: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 6u8, 2u8, 5555u16, 8080u16, 2u8, false, false, 0usize)
    run_single_verified(raw, p3_len, pkt, pl_syn, 1u64, maps, rc_box, val_box)
    let ok12a: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_PASS
    let pl_sa: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 6u8, 2u8, 5555u16, 443u16, 18u8, false, false, 0usize)
    run_single_verified(raw, p3_len, pkt, pl_sa, 1u64, maps, rc_box, val_box)
    let ok12b: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_DROP
    if ok12a && ok12b { passed = passed + 1u64; dig = fnv1a_u64(dig, 1201u64) } else { failed = failed + 1u64 }

    // 13: xdp_csum_helper -> PASS on valid IPv4 csum, DROP on corrupted csum
    let p4_len: usize = build_corpus_prog(4usize, raw)
    let pl_cs_ok: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 6u8, 2u8, 5555u16, 443u16, 2u8, false, false, 0usize)
    run_single_verified(raw, p4_len, pkt, pl_cs_ok, 1u64, maps, rc_box, val_box)
    let ok13a: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_PASS
    let pl_cs_bad: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 6u8, 2u8, 5555u16, 443u16, 2u8, true, false, 0usize)
    run_single_verified(raw, p4_len, pkt, pl_cs_bad, 1u64, maps, rc_box, val_box)
    let ok13b: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_DROP
    if ok13a && ok13b { passed = passed + 1u64; dig = fnv1a_u64(dig, 1301u64) } else { failed = failed + 1u64 }

    // 14: xdp_stack_spill_map -> PASS on allowed key=2, DROP on blocked key=3 & key=10
    let p5_len: usize = build_corpus_prog(5usize, raw)
    let pl_m_ok: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 6u8, 2u8, 5555u16, 443u16, 2u8, false, false, 0usize)
    run_single_verified(raw, p5_len, pkt, pl_m_ok, 1u64, maps, rc_box, val_box)
    let ok14a: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_PASS
    let pl_m_no: usize = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 6u8, 3u8, 5555u16, 443u16, 2u8, false, false, 0usize)
    run_single_verified(raw, p5_len, pkt, pl_m_no, 1u64, maps, rc_box, val_box)
    let ok14b: bool = rc_box[0usize] == VERIFY_OK && val_box[0usize] == XDP_DROP
    if ok14a && ok14b { passed = passed + 1u64; dig = fnv1a_u64(dig, 1401u64) } else { failed = failed + 1u64 }

    // 15: Pointer leak at EXIT rejected (r0 = r10; exit)
    n[0usize] = 0usize
    emit_insn(raw, n, ALU64_MOV_X, 0u8, 10u8, 0i64, 0i64)
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    run_single_verified(raw, n[0usize] * 8usize, pkt, 0usize, 0u64, maps, rc_box, val_box)
    if rc_box[0usize] == ERR_PTR_LEAK_EXIT { passed = passed + 1u64; dig = fnv1a_u64(dig, (-rc_box[0usize]) as u64) } else { failed = failed + 1u64 }

    // 16: CTX write rejected (*(u32*)(r1 + 0) = 0; r0 = 0; exit)
    n[0usize] = 0usize
    emit_insn(raw, n, OP_STW, 1u8, 0u8, 0i64, 0i64)
    emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 0i64)
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)
    run_single_verified(raw, n[0usize] * 8usize, pkt, 0usize, 0u64, maps, rc_box, val_box)
    if rc_box[0usize] == ERR_CTX_ACCESS { passed = passed + 1u64; dig = fnv1a_u64(dig, (-rc_box[0usize]) as u64) } else { failed = failed + 1u64 }

    // 17: Unmasked dynamic register shift (r5 from pkt [0..255] used in LSH64) rejected!
    n[0usize] = 0usize
    emit_insn(raw, n, ALU64_MOV_K, 0u8, 0u8, 0i64, 1i64)     // 0: r0 initialized for both branches
    emit_insn(raw, n, OP_LDXW, 2u8, 1u8, 0i64, 0i64)         // 1
    emit_insn(raw, n, OP_LDXW, 3u8, 1u8, 4i64, 0i64)         // 2
    emit_insn(raw, n, ALU64_MOV_X, 4u8, 2u8, 0i64, 0i64)     // 3
    emit_insn(raw, n, ALU64_ADD_K, 4u8, 0u8, 0i64, 1i64)     // 4
    emit_insn(raw, n, JMP_JGT_X, 4u8, 3u8, 2i64, 0i64)       // 5 -> pc 8 (exit with r0=1)
    emit_insn(raw, n, OP_LDXB, 5u8, 2u8, 0i64, 0i64)         // 6: r5 in [0, 255]
    emit_insn(raw, n, ALU64_LSH_X, 0u8, 5u8, 0i64, 0i64)     // 7: unmasked shift >= 64 -> REJECT!
    emit_insn(raw, n, JMP_EXIT_OP, 0u8, 0u8, 0i64, 0i64)     // 8
    run_single_verified(raw, n[0usize] * 8usize, pkt, 1usize, 0u64, maps, rc_box, val_box)
    if rc_box[0usize] == ERR_INVALID_SHIFT { passed = passed + 1u64; dig = fnv1a_u64(dig, (-rc_box[0usize]) as u64) } else { failed = failed + 1u64 }

    // Cases 18..38: All 21 Unsafe Verifier Negative Controls!
    for nid in 0usize..NUM_NEG_PROGS {
      let nlen: usize = build_neg_prog(nid, raw, exp_err)
      run_single_verified(raw, nlen, pkt, pl_good, 1u64, maps, rc_box, val_box)
      if rc_box[0usize] == exp_err[0usize] {
        passed = passed + 1u64
        dig = fnv1a_u64(dig, ((nid as u64) << 8u64) ^ ((-rc_box[0usize]) as u64))
      } else {
        failed = failed + 1u64
      }
    }

    let final_dig: u64 = splitmix64(dig)
    if failed == 0u64 {
      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;74;222;128m")
      stdout_str("SELFTEST PASS"); stdout_esc(color, "[0m")
      stdout_str(" passed="); stdout_u64(passed)
      stdout_str("/"); stdout_u64(passed + failed)
      stdout_str(" verifier_negatives="); stdout_u64(NUM_NEG_PROGS as u64 + 3u64)
      stdout_str(" digest="); stdout_hex_u64(final_dig)
      stdout_str("\n")
      return 0i32
    }
    stderr_str("phase_ebpf selftest FAILED: passed=")
    stderr_u64(passed)
    stderr_str(" failed=")
    stderr_u64(failed)
    stderr_str("\n")
    1i32
  }
}

// ============================================================================
// 9. Corpus Inspection & Matched 1c / 15c XDP Packet-Filtering Benchmark
// ============================================================================

// Pre-decoded quickened VM opcodes + general 2-insn macro-op fusion.
// 100% general for any verified RFC 9669 bytecode DAG (never fuses across jump targets).
const QOP_SLOW: u64             = 0u64
const QOP_LDXB: u64             = 1u64
const QOP_LDXH: u64             = 2u64
const QOP_LDXW: u64             = 3u64
const QOP_LDXDW: u64            = 4u64
const QOP_ALU64_MOV_K: u64      = 5u64
const QOP_ALU64_MOV_X: u64      = 6u64
const QOP_ALU64_ADD_K: u64      = 7u64
const QOP_ALU64_ADD_X: u64      = 8u64
const QOP_ALU64_SUB_K: u64      = 9u64
const QOP_ALU64_SUB_X: u64      = 10u64
const QOP_ALU64_AND_K: u64      = 11u64
const QOP_ALU64_AND_X: u64      = 12u64
const QOP_ALU64_OR_K: u64       = 13u64
const QOP_ALU64_LSH_K: u64      = 14u64
const QOP_ALU64_RSH_K: u64      = 15u64
const QOP_JMP_JEQ_K: u64        = 16u64
const QOP_JMP_JNE_K: u64        = 17u64
const QOP_JMP_JGT_X: u64        = 18u64
const QOP_JMP_JGT_K: u64        = 19u64
const QOP_JMP_JGE_K: u64        = 20u64
const QOP_JMP_JLT_K: u64        = 21u64
const QOP_JMP_JLE_K: u64        = 22u64
const QOP_JMP_JSET_K: u64       = 23u64
const QOP_JMP_JA: u64           = 24u64
const QOP_JMP_EXIT: u64         = 25u64
const QOP_END_BE16: u64         = 26u64
const QOP_END_BE32: u64         = 27u64
const QOP_ST_W: u64             = 28u64
const QOP_STX_DW: u64           = 29u64
const QOP_LD_IMM64: u64         = 30u64
const QOP_ALU64_JEQ_X: u64      = 31u64
// Fused 2-instruction RFC 9669 macro-ops (steps += 2u64)
const QOP_F_MOVK_EXIT: u64      = 32u64
const QOP_F_MOVX_ADDK: u64      = 33u64
const QOP_F_ADDK_JGTX: u64      = 34u64
const QOP_F_LDXH_BE16: u64      = 35u64
const QOP_F_LDXB_ANDK: u64      = 36u64
const QOP_F_LDXB_JNEK: u64      = 37u64
const QOP_F_LDXB_JEQK: u64      = 38u64
const QOP_F_LDXW_BE32: u64      = 39u64
const QOP_F_LDXW_2: u64         = 40u64
const QOP_F_ANDK_LSHK: u64      = 41u64
const QOP_F_LDXH_JNEK: u64      = 42u64
const QOP_F_LDXH_JEQK: u64      = 43u64
const QOP_F_MOVX_MOVX: u64      = 44u64
const QOP_F_LDXB_RSHK: u64      = 45u64
const QOP_F_BE16_JNEK: u64      = 46u64
const QOP_F_BE16_JEQK: u64      = 47u64
const QOP_JMP_JLT_X: u64        = 48u64
const QOP_STX_W: u64            = 49u64
const QOP_F_MOVX_RSHK: u64      = 50u64
// Fused 3-instruction RFC 9669 network-parser macro-ops (steps += 3u64)
const QOP_F_LDXH_BE16_JNEK: u64 = 51u64
const QOP_F_LDXH_BE16_JEQK: u64 = 52u64
const QOP_F_MOVX_ADDK_JGTX: u64 = 53u64

fn ebpf_exec_slow_step(
  p_raw: &[u64], pc: usize, pkt: &[u8], pkt_len: usize, ifindex: u64,
  regs: &mut [u64], stack: &mut [u8], maps: &mut [u8],
  out_act: &mut [u64]
) -> usize
requires regs.len() >= 16usize
requires stack.len() >= STACK_SIZE
requires maps.len() >= TOTAL_MAP_BYTES
requires out_act.len() >= 1usize
{
  let w: u64 = p_raw[pc]
  let op: u8 = (w & 255u64) as u8
  let dst: usize = ((w >> 8u64) & 15u64) as usize
  let src: usize = ((w >> 12u64) & 15u64) as usize
  let off_u16: u64 = (w >> 16u64) & 65535u64
  let imm_u32: u64 = (w >> 32u64) & U32_MASK
  let cls: u8 = op & 7u8

  if cls == CLS_LDX {
    let addr: u64 = wrapping_add(regs[src], sext16_u64(off_u16))
    let seg: u64 = addr >> SEG_SHIFT
    let aoff: usize = (addr & SEG_OFF_MASK) as usize
    let sz: usize = mem_size_bytes(op)
    let mut val: u64 = 0u64
    if seg == SEG_PKT_ID {
      if aoff + sz <= pkt_len { val = mem_load_le(pkt, aoff, sz) }
    } else if seg == SEG_CTX_ID {
      if aoff == 0usize || aoff == 8usize { val = SEG_PKT_BASE }
      else if aoff == 4usize { val = SEG_PKT_BASE + (pkt_len as u64) }
      else if aoff == 12usize { val = ifindex }
    } else if seg == SEG_STACK_ID {
      if aoff + sz <= STACK_SIZE { val = mem_load_le(stack, aoff, sz) }
    } else if seg == SEG_MAP_ID {
      if aoff + sz <= TOTAL_MAP_BYTES { val = mem_load_le(maps, aoff, sz) }
    }
    if (op & 224u8) == MODE_MEMSX {
      if sz == 1usize { val = sext8_u64(val) }
      else if sz == 2usize { val = sext16_u64(val) }
      else if sz == 4usize { val = sext32_u64(val) }
    }
    regs[dst] = val
    return pc + 1usize
  }

  if cls == CLS_ALU64 {
    let code: u8 = op & 240u8
    let rv: u64 = if (op & 8u8) != 0u8 { regs[src] } else { sext32_u64(imm_u32) }
    if code == ALU_MOV {
      if (op & 8u8) != 0u8 && off_u16 != 0u64 {
        if off_u16 == 8u64 { regs[dst] = sext8_u64(rv) }
        else if off_u16 == 16u64 { regs[dst] = sext16_u64(rv) }
        else { regs[dst] = sext32_u64(rv) }
      } else { regs[dst] = rv }
    } else if code == ALU_ADD { regs[dst] = wrapping_add(regs[dst], rv) }
    else if code == ALU_SUB { regs[dst] = wsub64(regs[dst], rv) }
    else if code == ALU_AND { regs[dst] = regs[dst] & rv }
    else if code == ALU_OR { regs[dst] = regs[dst] | rv }
    else if code == ALU_XOR { regs[dst] = regs[dst] ^ rv }
    else if code == ALU_LSH { regs[dst] = regs[dst] << (rv & 63u64) }
    else if code == ALU_RSH { regs[dst] = regs[dst] >> (rv & 63u64) }
    else if code == ALU_ARSH { regs[dst] = arsh64(regs[dst], rv) }
    else if code == ALU_MUL { regs[dst] = wrapping_mul(regs[dst], rv) }
    else if code == ALU_NEG { regs[dst] = wneg64(regs[dst]) }
    else if code == ALU_DIV {
      if off_u16 == 1u64 { regs[dst] = sdiv64_rfc(regs[dst], rv) }
      else { regs[dst] = if rv == 0u64 { 0u64 } else { regs[dst] / rv } }
    } else if code == ALU_MOD {
      if off_u16 == 1u64 { regs[dst] = smod64_rfc(regs[dst], rv) }
      else { regs[dst] = if rv == 0u64 { regs[dst] } else { regs[dst] % rv } }
    } else if code == ALU_END {
      if imm_u32 == 16u64 { regs[dst] = bswap16(regs[dst]) }
      else if imm_u32 == 32u64 { regs[dst] = bswap32(regs[dst]) }
      else { regs[dst] = bswap64(regs[dst]) }
    }
    return pc + 1usize
  }

  if cls == CLS_JMP || cls == CLS_JMP32 {
    let code: u8 = op & 240u8
    if code == JMP_EXIT {
      out_act[0usize] = regs[0usize]
      return p_raw.len() + 1usize
    }
    if code == JMP_JA {
      let joff_u: u64 = if cls == CLS_JMP32 { sext32_u64(imm_u32) } else { sext16_u64(off_u16) }
      return wrapping_add(pc as u64, wrapping_add(1u64, joff_u)) as usize
    }
    if code == JMP_CALL {
      let hid: i32 = sext32_i64(imm_u32) as i32
      if hid == HELPER_MAP_LOOKUP_ELEM {
        let map_id: usize = (regs[1usize] & SEG_OFF_MASK) as usize
        let koff: usize = (regs[2usize] & SEG_OFF_MASK) as usize
        let key: usize = if koff + 4usize <= STACK_SIZE { ((stack[koff] as u64) | ((stack[koff + 1usize] as u64) << 8u64) | ((stack[koff + 2usize] as u64) << 16u64) | ((stack[koff + 3usize] as u64) << 24u64)) as usize } else { MAP_ENTRIES }
        if map_id < NUM_MAPS && key < MAP_ENTRIES {
          regs[0usize] = SEG_MAP_BASE + ((map_id * MAP_STRIDE + key * MAP_VAL_SIZE) as u64)
        } else {
          regs[0usize] = 0u64
        }
      } else if hid == HELPER_CSUM_DIFF {
        let faddr: u64 = regs[1usize]
        let fsz: usize = (regs[2usize] & 1023u64) as usize
        let taddr: u64 = regs[3usize]
        let tsz: usize = (regs[4usize] & 1023u64) as usize
        let mut acc: u64 = regs[5usize] & U32_MASK
        if fsz > 0usize {
          let fseg: u64 = faddr >> SEG_SHIFT
          let foff: usize = (faddr & SEG_OFF_MASK) as usize
          if fseg == SEG_PKT_ID && foff + fsz <= pkt_len {
            acc = csum_add_u16_slice(acc, pkt, foff, fsz, true)
          } else if fseg == SEG_STACK_ID && foff + fsz <= STACK_SIZE {
            acc = csum_add_u16_slice(acc, stack, foff, fsz, true)
          }
        }
        if tsz > 0usize {
          let tseg: u64 = taddr >> SEG_SHIFT
          let toff: usize = (taddr & SEG_OFF_MASK) as usize
          if tseg == SEG_PKT_ID && toff + tsz <= pkt_len {
            acc = csum_add_u16_slice(acc, pkt, toff, tsz, false)
          } else if tseg == SEG_STACK_ID && toff + tsz <= STACK_SIZE {
            acc = csum_add_u16_slice(acc, stack, toff, tsz, false)
          }
        }
        while (acc >> 16u64) != 0u64 { acc = (acc & 65535u64) + (acc >> 16u64) }
        regs[0usize] = acc & U32_MASK
      } else if hid == HELPER_TAIL_CALL {
        regs[0usize] = 0u64
      }
      return pc + 1usize
    }
    let is32: bool = cls == CLS_JMP32
    let a: u64 = if is32 { regs[dst] & U32_MASK } else { regs[dst] }
    let b: u64 = if (op & 8u8) != 0u8 {
      if is32 { regs[src] & U32_MASK } else { regs[src] }
    } else {
      if is32 { imm_u32 } else { sext32_u64(imm_u32) }
    }
    let mut take: bool = false
    if code == JMP_JEQ { take = a == b }
    else if code == JMP_JNE { take = a != b }
    else if code == JMP_JGT { take = a > b }
    else if code == JMP_JGE { take = a >= b }
    else if code == JMP_JLT { take = a < b }
    else if code == JMP_JLE { take = a <= b }
    else if code == JMP_JSET { take = (a & b) != 0u64 }
    else if code == JMP_JSGT { take = if is32 { slt32(b, a) } else { slt64(b, a) } }
    else if code == JMP_JSGE { take = if is32 { sle32(b, a) } else { sle64(b, a) } }
    else if code == JMP_JSLT { take = if is32 { slt32(a, b) } else { slt64(a, b) } }
    else if code == JMP_JSLE { take = if is32 { sle32(a, b) } else { sle64(a, b) } }
    if take { return wrapping_add(pc as u64, wrapping_add(1u64, sext16_u64(off_u16))) as usize }
    return pc + 1usize
  }

  if cls == CLS_ALU {
    let code: u8 = op & 240u8
    if code == ALU_END {
      if (op & 8u8) == 0u8 {
        if imm_u32 == 16u64 { regs[dst] = regs[dst] & 65535u64 }
        else if imm_u32 == 32u64 { regs[dst] = regs[dst] & U32_MASK }
      } else {
        if imm_u32 == 16u64 { regs[dst] = bswap16(regs[dst]) }
        else if imm_u32 == 32u64 { regs[dst] = bswap32(regs[dst]) }
        else { regs[dst] = bswap64(regs[dst]) }
      }
      return pc + 1usize
    }
    let a: u64 = regs[dst] & U32_MASK
    let b: u64 = if (op & 8u8) != 0u8 { regs[src] & U32_MASK } else { imm_u32 }
    let mut res: u64 = 0u64
    if code == ALU_MOV {
      if (op & 8u8) != 0u8 && off_u16 != 0u64 {
        if off_u16 == 8u64 { res = sext8_u64(b) & U32_MASK }
        else { res = sext16_u64(b) & U32_MASK }
      } else { res = b }
    } else if code == ALU_ADD { res = wrapping_add(a, b) & U32_MASK }
    else if code == ALU_SUB { res = wsub64(a, b) & U32_MASK }
    else if code == ALU_MUL { res = wrapping_mul(a, b) & U32_MASK }
    else if code == ALU_DIV {
      if off_u16 == 1u64 { res = sdiv32_rfc(a, b) }
      else { res = if b == 0u64 { 0u64 } else { (a / b) & U32_MASK } }
    } else if code == ALU_MOD {
      if off_u16 == 1u64 { res = smod32_rfc(a, b) }
      else { res = if b == 0u64 { a } else { (a % b) & U32_MASK } }
    } else if code == ALU_OR { res = (a | b) & U32_MASK }
    else if code == ALU_AND { res = (a & b) & U32_MASK }
    else if code == ALU_XOR { res = (a ^ b) & U32_MASK }
    else if code == ALU_LSH { res = (a << (b & 31u64)) & U32_MASK }
    else if code == ALU_RSH { res = a >> (b & 31u64) }
    else if code == ALU_ARSH { res = arsh32(a, b) }
    else if code == ALU_NEG { res = wneg64(a) & U32_MASK }
    regs[dst] = res
    return pc + 1usize
  }

  if cls == CLS_ST || cls == CLS_STX {
    let addr: u64 = wrapping_add(regs[dst], sext16_u64(off_u16))
    let seg: u64 = addr >> SEG_SHIFT
    let aoff: usize = (addr & SEG_OFF_MASK) as usize
    let sz: usize = mem_size_bytes(op)
    let val: u64 = if cls == CLS_STX { regs[src] } else { sext32_u64(imm_u32) }
    if seg == SEG_STACK_ID {
      if aoff + sz <= STACK_SIZE { mem_store_le(stack, aoff, sz, val) }
    } else if seg == SEG_MAP_ID {
      if aoff + sz <= TOTAL_MAP_BYTES { mem_store_le(maps, aoff, sz, val) }
    }
    return pc + 1usize
  }

  pc + 1usize
}

fn predecode_ebpf_prog(
  all_words: &[u64], prog_off: usize, prog_len: usize,
  dec_hdr: &mut [u64], dec_arg: &mut [u64]
) -> ()
requires prog_off <= all_words.len()
requires prog_len <= all_words.len() - prog_off
requires prog_off <= dec_hdr.len()
requires prog_len <= dec_hdr.len() - prog_off
requires prog_off <= dec_arg.len()
requires prog_len <= dec_arg.len() - prog_off
{
  region pd {
    let mut is_tgt = alloc<u8>(prog_len + 1usize) in pd
    for i in 0usize..(prog_len + 1usize) { is_tgt[i] = 0u8 }

    // Pass A: mark all jump targets so macro-op fusion never crosses a branch target.
    let mut p0: usize = 0usize
    while p0 < prog_len {
      let w0: u64 = all_words[prog_off + p0]
      let op0: u8 = (w0 & 255u64) as u8
      if op0 == OP_LD_IMM64 {
        p0 = p0 + 2usize
        continue
      }
      let cls0: u8 = op0 & 7u8
      let code0: u8 = op0 & 240u8
      if (cls0 == CLS_JMP || cls0 == CLS_JMP32) && code0 != JMP_EXIT && code0 != JMP_CALL {
        let joff_u: u64 = if cls0 == CLS_JMP32 && code0 == JMP_JA {
          sext32_u64((w0 >> 32u64) & U32_MASK)
        } else {
          sext16_u64((w0 >> 16u64) & 65535u64)
        }
        let tgt: usize = wrapping_add(p0 as u64, wrapping_add(1u64, joff_u)) as usize
        if tgt < prog_len { is_tgt[tgt] = 1u8 }
      }
      p0 = p0 + 1usize
    }

    // Pass B: decode + fuse safe adjacent pairs.
    let mut pc: usize = 0usize
    while pc < prog_len {
      let idx: usize = prog_off + pc
      let w: u64 = all_words[idx]
      let op: u8 = (w & 255u64) as u8
      let dst: u64 = (w >> 8u64) & 15u64
      let src: u64 = (w >> 12u64) & 15u64
      let off_u16: u64 = (w >> 16u64) & 65535u64
      let imm_u32: u64 = (w >> 32u64) & U32_MASK
      let cls: u8 = op & 7u8
      let code: u8 = op & 240u8
      let is_x: bool = (op & 8u8) != 0u8
      let mut qop: u64 = QOP_SLOW
      let mut extra1: u64 = 0u64
      let mut extra2: u64 = 0u64
      let mut src_out: u64 = src
      let mut arg: u64 = 0u64
      let can_fuse: bool = (pc + 1usize < prog_len) && (is_tgt[pc + 1usize] == 0u8)
      let can_fuse3: bool = can_fuse && (pc + 2usize < prog_len) && (is_tgt[pc + 2usize] == 0u8)

      if op == OP_LD_IMM64 {
        qop = QOP_LD_IMM64
        if src == 1u64 {
          arg = SEG_MAP_BASE | imm_u32
        } else {
          let w2: u64 = if pc + 1usize < prog_len { all_words[idx + 1usize] } else { 0u64 }
          arg = imm_u32 | (((w2 >> 32u64) & U32_MASK) << 32u64)
        }
        dec_hdr[idx] = qop | (dst << 8u64) | (src << 12u64)
        dec_arg[idx] = arg
        if pc + 1usize < prog_len {
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
        }
        pc = pc + 2usize
        continue
      }

      if can_fuse3 {
        let wn1: u64 = all_words[idx + 1usize]
        let opn1: u8 = (wn1 & 255u64) as u8
        let dstn1: u64 = (wn1 >> 8u64) & 15u64
        let immn1: u64 = (wn1 >> 32u64) & U32_MASK
        let clsn1: u8 = opn1 & 7u8
        let coden1: u8 = opn1 & 240u8
        let is_xn1: bool = (opn1 & 8u8) != 0u8
        let wn2: u64 = all_words[idx + 2usize]
        let opn2: u8 = (wn2 & 255u64) as u8
        let dstn2: u64 = (wn2 >> 8u64) & 15u64
        let offn2: u64 = (wn2 >> 16u64) & 65535u64
        let immn2: u64 = (wn2 >> 32u64) & U32_MASK
        let clsn2: u8 = opn2 & 7u8
        let coden2: u8 = opn2 & 240u8
        let is_xn2: bool = (opn2 & 8u8) != 0u8
        // 3-op: MOV64_X rD, rS ; ADD64_K rD, imm ; JGT64_X rD, rLim, tgt (canonical XDP bounds check)
        if cls == CLS_ALU64 && code == ALU_MOV && is_x && off_u16 == 0u64 && clsn1 == CLS_ALU64 && coden1 == ALU_ADD && !is_xn1 && dstn1 == dst && clsn2 == CLS_JMP && coden2 == JMP_JGT && is_xn2 && dstn2 == dst {
          let srcn2: u64 = (wn2 >> 12u64) & 15u64
          let tgtn: u64 = wrapping_add((pc + 2usize) as u64, wrapping_add(1u64, sext16_u64(offn2))) & 65535u64
          qop = QOP_F_MOVX_ADDK_JGTX
          dec_hdr[idx] = qop | (dst << 8u64) | (src << 12u64) | (srcn2 << 16u64) | (tgtn << 32u64)
          dec_arg[idx] = sext32_u64(immn1)
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          dec_hdr[idx + 2usize] = QOP_SLOW
          dec_arg[idx + 2usize] = 0u64
          pc = pc + 3usize
          continue
        }
        // 3-op: LDXH rD, [rS + off] ; END_BE16 rD ; JNE/JEQ rD, imm, tgt
        if op == OP_LDXH && (clsn1 == CLS_ALU64 || (clsn1 == CLS_ALU && is_xn1)) && coden1 == ALU_END && immn1 == 16u64 && dstn1 == dst && clsn2 == CLS_JMP && !is_xn2 && (coden2 == JMP_JNE || coden2 == JMP_JEQ) && dstn2 == dst {
          let tgtn: u64 = wrapping_add((pc + 2usize) as u64, wrapping_add(1u64, sext16_u64(offn2))) & 65535u64
          qop = if coden2 == JMP_JNE { QOP_F_LDXH_BE16_JNEK } else { QOP_F_LDXH_BE16_JEQK }
          dec_hdr[idx] = qop | (dst << 8u64) | (src << 12u64) | (off_u16 << 16u64) | (tgtn << 32u64)
          dec_arg[idx] = sext32_u64(immn2)
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          dec_hdr[idx + 2usize] = QOP_SLOW
          dec_arg[idx + 2usize] = 0u64
          pc = pc + 3usize
          continue
        }
      }

      if can_fuse {
        let wn: u64 = all_words[idx + 1usize]
        let opn: u8 = (wn & 255u64) as u8
        let dstn: u64 = (wn >> 8u64) & 15u64
        let srcn: u64 = (wn >> 12u64) & 15u64
        let offn: u64 = (wn >> 16u64) & 65535u64
        let immn: u64 = (wn >> 32u64) & U32_MASK
        let clsn: u8 = opn & 7u8
        let coden: u8 = opn & 240u8
        let is_xn: bool = (opn & 8u8) != 0u8

        // 1. MOV64_K rD, imm ; EXIT
        if cls == CLS_ALU64 && code == ALU_MOV && !is_x && clsn == CLS_JMP && coden == JMP_EXIT {
          qop = QOP_F_MOVK_EXIT
          arg = sext32_u64(imm_u32)
          dec_hdr[idx] = qop | (dst << 8u64)
          dec_arg[idx] = arg
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 2. MOV64_X rD, rS ; ADD64_K rD, imm
        if cls == CLS_ALU64 && code == ALU_MOV && is_x && off_u16 == 0u64 && clsn == CLS_ALU64 && coden == ALU_ADD && !is_xn && dstn == dst {
          qop = QOP_F_MOVX_ADDK
          arg = sext32_u64(immn)
          dec_hdr[idx] = qop | (dst << 8u64) | (src << 12u64)
          dec_arg[idx] = arg
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 3. ADD64_K rD, imm ; JGT64_X rD, rS2, tgt
        if cls == CLS_ALU64 && code == ALU_ADD && !is_x && clsn == CLS_JMP && coden == JMP_JGT && is_xn && dstn == dst {
          let tgtn: u64 = wrapping_add((pc + 1usize) as u64, wrapping_add(1u64, sext16_u64(offn))) & 65535u64
          qop = QOP_F_ADDK_JGTX
          src_out = srcn
          extra1 = tgtn
          arg = sext32_u64(imm_u32)
          dec_hdr[idx] = qop | (dst << 8u64) | (src_out << 12u64) | (extra1 << 16u64)
          dec_arg[idx] = arg
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 4. LDXH rD, [rS + off] ; END_BE16 rD
        if op == OP_LDXH && (clsn == CLS_ALU64 || (clsn == CLS_ALU && is_xn)) && coden == ALU_END && immn == 16u64 && dstn == dst {
          qop = QOP_F_LDXH_BE16
          arg = sext16_u64(off_u16)
          dec_hdr[idx] = qop | (dst << 8u64) | (src << 12u64)
          dec_arg[idx] = arg
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 5. LDXW rD, [rS + off] ; END_BE32 rD
        if op == OP_LDXW && (clsn == CLS_ALU64 || (clsn == CLS_ALU && is_xn)) && coden == ALU_END && immn == 32u64 && dstn == dst {
          qop = QOP_F_LDXW_BE32
          arg = sext16_u64(off_u16)
          dec_hdr[idx] = qop | (dst << 8u64) | (src << 12u64)
          dec_arg[idx] = arg
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 6. LDXB rD, [rS + off] ; AND64_K rD, imm
        if op == OP_LDXB && clsn == CLS_ALU64 && coden == ALU_AND && !is_xn && dstn == dst {
          qop = QOP_F_LDXB_ANDK
          extra1 = off_u16
          arg = sext32_u64(immn)
          dec_hdr[idx] = qop | (dst << 8u64) | (src << 12u64) | (extra1 << 16u64)
          dec_arg[idx] = arg
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 7. LDXB rD, [rS + off] ; JNE64_K / JEQ64_K rD, imm, tgt
        if op == OP_LDXB && clsn == CLS_JMP && !is_xn && (coden == JMP_JNE || coden == JMP_JEQ) && dstn == dst {
          let tgtn: u64 = wrapping_add((pc + 1usize) as u64, wrapping_add(1u64, sext16_u64(offn))) & 65535u64
          qop = if coden == JMP_JNE { QOP_F_LDXB_JNEK } else { QOP_F_LDXB_JEQK }
          extra1 = off_u16
          extra2 = tgtn
          arg = sext32_u64(immn)
          dec_hdr[idx] = qop | (dst << 8u64) | (src << 12u64) | (extra1 << 16u64) | (extra2 << 32u64)
          dec_arg[idx] = arg
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 8. LDXW rD1, [rS1 + off1] ; LDXW rD2, [rS2 + off2] (e.g. XDP ctx data + data_end load)
        if op == OP_LDXW && opn == OP_LDXW && off_u16 < 16u64 && offn < 16u64 && src == 1u64 && srcn == 1u64 {
          qop = QOP_F_LDXW_2
          dec_hdr[idx] = qop | (dst << 8u64) | (dstn << 12u64) | (off_u16 << 16u64) | (offn << 32u64)
          dec_arg[idx] = 0u64
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 9. AND64_K rD, mask ; LSH64_K rD, shift
        if cls == CLS_ALU64 && code == ALU_AND && !is_x && clsn == CLS_ALU64 && coden == ALU_LSH && !is_xn && dstn == dst {
          qop = QOP_F_ANDK_LSHK
          dec_hdr[idx] = qop | (dst << 8u64) | ((immn & 63u64) << 16u64)
          dec_arg[idx] = sext32_u64(imm_u32)
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 10. END_BE16 rD ; JNE64_K / JEQ64_K rD, imm, tgt
        if (cls == CLS_ALU64 || (cls == CLS_ALU && is_x)) && code == ALU_END && imm_u32 == 16u64 && clsn == CLS_JMP && !is_xn && (coden == JMP_JNE || coden == JMP_JEQ) && dstn == dst {
          let tgtn: u64 = wrapping_add((pc + 1usize) as u64, wrapping_add(1u64, sext16_u64(offn))) & 65535u64
          qop = if coden == JMP_JNE { QOP_F_BE16_JNEK } else { QOP_F_BE16_JEQK }
          dec_hdr[idx] = qop | (dst << 8u64) | (tgtn << 16u64)
          dec_arg[idx] = sext32_u64(immn)
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
        // 11. MOV64_X rD, rS ; RSH64_K rD, sh
        if cls == CLS_ALU64 && code == ALU_MOV && is_x && off_u16 == 0u64 && clsn == CLS_ALU64 && coden == ALU_RSH && !is_xn && dstn == dst {
          qop = QOP_F_MOVX_RSHK
          dec_hdr[idx] = qop | (dst << 8u64) | (src << 12u64) | ((immn & 63u64) << 16u64)
          dec_arg[idx] = 0u64
          dec_hdr[idx + 1usize] = QOP_SLOW
          dec_arg[idx + 1usize] = 0u64
          pc = pc + 2usize
          continue
        }
      }

      if cls == CLS_LDX {
        arg = sext16_u64(off_u16)
        if op == OP_LDXB { qop = QOP_LDXB }
        else if op == OP_LDXH { qop = QOP_LDXH }
        else if op == OP_LDXW { qop = QOP_LDXW }
        else if op == OP_LDXDW { qop = QOP_LDXDW }
      } else if cls == CLS_ALU64 {
        if code == ALU_MOV && (!is_x || off_u16 == 0u64) {
          qop = if is_x { QOP_ALU64_MOV_X } else { QOP_ALU64_MOV_K }
          arg = sext32_u64(imm_u32)
        } else if code == ALU_ADD {
          qop = if is_x { QOP_ALU64_ADD_X } else { QOP_ALU64_ADD_K }
          arg = sext32_u64(imm_u32)
        } else if code == ALU_SUB {
          qop = if is_x { QOP_ALU64_SUB_X } else { QOP_ALU64_SUB_K }
          arg = sext32_u64(imm_u32)
        } else if code == ALU_AND {
          qop = if is_x { QOP_ALU64_AND_X } else { QOP_ALU64_AND_K }
          arg = sext32_u64(imm_u32)
        } else if code == ALU_OR && !is_x {
          qop = QOP_ALU64_OR_K
          arg = sext32_u64(imm_u32)
        } else if code == ALU_LSH && !is_x {
          qop = QOP_ALU64_LSH_K
          arg = imm_u32 & 63u64
        } else if code == ALU_RSH && !is_x {
          qop = QOP_ALU64_RSH_K
          arg = imm_u32 & 63u64
        } else if code == ALU_END {
          if imm_u32 == 16u64 { qop = QOP_END_BE16 }
          else if imm_u32 == 32u64 { qop = QOP_END_BE32 }
        }
      } else if cls == CLS_JMP {
        if code == JMP_EXIT {
          qop = QOP_JMP_EXIT
        } else if code == JMP_JA {
          qop = QOP_JMP_JA
          extra1 = wrapping_add(pc as u64, wrapping_add(1u64, sext16_u64(off_u16))) & 65535u64
        } else if code != JMP_CALL {
          extra1 = wrapping_add(pc as u64, wrapping_add(1u64, sext16_u64(off_u16))) & 65535u64
          arg = sext32_u64(imm_u32)
          if !is_x {
            if code == JMP_JEQ { qop = QOP_JMP_JEQ_K }
            else if code == JMP_JNE { qop = QOP_JMP_JNE_K }
            else if code == JMP_JGT { qop = QOP_JMP_JGT_K }
            else if code == JMP_JGE { qop = QOP_JMP_JGE_K }
            else if code == JMP_JLT { qop = QOP_JMP_JLT_K }
            else if code == JMP_JLE { qop = QOP_JMP_JLE_K }
            else if code == JMP_JSET { qop = QOP_JMP_JSET_K }
          } else {
            if code == JMP_JGT { qop = QOP_JMP_JGT_X }
            else if code == JMP_JEQ { qop = QOP_ALU64_JEQ_X }
            else if code == JMP_JLT { qop = QOP_JMP_JLT_X }
          }
        }
      } else if cls == CLS_ALU && code == ALU_END && is_x {
        if imm_u32 == 16u64 { qop = QOP_END_BE16 }
        else if imm_u32 == 32u64 { qop = QOP_END_BE32 }
      } else if op == OP_STW {
        qop = QOP_ST_W
        extra1 = sext16_u64(off_u16) & 65535u64
        arg = sext32_u64(imm_u32)
      } else if op == OP_STXW {
        qop = QOP_STX_W
        extra1 = sext16_u64(off_u16) & 65535u64
        arg = sext16_u64(off_u16)
      } else if op == OP_STXDW {
        qop = QOP_STX_DW
        extra1 = sext16_u64(off_u16) & 65535u64
        arg = sext16_u64(off_u16)
      }

      dec_hdr[idx] = qop | (dst << 8u64) | (src_out << 12u64) | (extra1 << 16u64) | (extra2 << 32u64)
      dec_arg[idx] = arg
      pc = pc + 1usize
    }
  }
}

fn bench_worker_range(
  s: usize, e: usize, prog_sel: i32,
  all_words: &[u64], dec_hdr: &[u64], dec_arg: &[u64],
  prog_offs: &[usize], prog_lens: &[usize],
  ring_buf: &[u8], ring_lens: &[usize],
  maps_init: &[u8],
  out_res: &mut [u64]
) -> () {
  region wr {
    let mut regs = alloc<u64>(16usize) in wr
    let mut stack = alloc<u8>(STACK_SIZE) in wr
    let mut maps = alloc<u8>(TOTAL_MAP_BYTES) in wr
    let mut act_box = alloc<u64>(1usize) in wr
    for i in 0usize..16usize { regs[i] = 0u64 }
    for i in 0usize..STACK_SIZE { stack[i] = 0u8 }
    for k in 0usize..(TOTAL_MAP_BYTES / 4usize) {
      let bo: usize = k * 4usize
      store_le32(maps, bo, load_le32(maps_init, bo))
    }

    let mut pass_c: u64 = 0u64
    let mut drop_c: u64 = 0u64
    let mut other_c: u64 = 0u64
    let mut tot_insns: u64 = 0u64
    let mut sum_h: u64 = 0u64
    let mut xor_h: u64 = 0u64

    let mut idx: usize = s
    let mut cur_pid: usize = if prog_sel < 0i32 { s % NUM_CORPUS_PROGS } else { prog_sel as usize }
    while idx < e {
      let pid: usize = cur_pid
      let rslot: usize = idx & (RING_PKTS - 1usize)
      let prog_off: usize = prog_offs[pid]
      let prog_len: usize = prog_lens[pid]
      let pkt_off: usize = rslot * RING_STRIDE
      let pkt_len: usize = ring_lens[rslot]
      let ifindex: u64 = (idx & 63usize) as u64
      if prog_off > all_words.len() || prog_len > all_words.len() - prog_off || prog_off > dec_hdr.len() || prog_len > dec_hdr.len() - prog_off || prog_off > dec_arg.len() || prog_len > dec_arg.len() - prog_off || pkt_off > ring_buf.len() || pkt_len > ring_buf.len() - pkt_off {
        if prog_sel < 0i32 {
          cur_pid = cur_pid + 1usize
          if cur_pid == NUM_CORPUS_PROGS { cur_pid = 0usize }
        }
        idx = idx + 1usize
        continue
      }
      let p_hdr: &[u64] = &dec_hdr[prog_off..(prog_off + prog_len)]
      let p_arg: &[u64] = &dec_arg[prog_off..(prog_off + prog_len)]
      let p_raw: &[u64] = &all_words[prog_off..(prog_off + prog_len)]
      let pkt: &[u8] = &ring_buf[pkt_off..(pkt_off + pkt_len)]

      regs[1usize] = SEG_CTX_BASE
      regs[10usize] = SEG_STACK_BASE + (STACK_SIZE as u64)

      let mut pc: usize = 0usize
      let mut steps: u64 = 0u64
      let mut act: u64 = 0u64

      while pc < p_raw.len() {
        let hdr: u64 = p_hdr[pc]
        let qop: u64 = hdr & 255u64
        let dst: usize = ((hdr >> 8u64) & 15u64) as usize
        let src: usize = ((hdr >> 12u64) & 15u64) as usize
        let arg: u64 = p_arg[pc]

        if qop == QOP_F_MOVX_ADDK_JGTX {
          steps = steps + 3u64
          let lim_r: usize = ((hdr >> 16u64) & 15u64) as usize
          let v: u64 = wrapping_add(regs[src], arg)
          regs[dst] = v
          if v > regs[lim_r] { pc = ((hdr >> 32u64) & 65535u64) as usize } else { pc = pc + 3usize }
          continue
        }
        if qop == QOP_F_LDXH_BE16_JNEK {
          steps = steps + 3u64
          let addr: u64 = wrapping_add(regs[src], sext16_u64((hdr >> 16u64) & 65535u64))
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_PKT_ID {
            if aoff + 2usize <= pkt_len {
              val = ((pkt[aoff] as u64) << 8u64) | (pkt[aoff + 1usize] as u64)
            }
          } else if seg == SEG_STACK_ID {
            if aoff + 2usize <= STACK_SIZE {
              val = ((stack[aoff] as u64) << 8u64) | (stack[aoff + 1usize] as u64)
            }
          } else if seg == SEG_MAP_ID {
            if aoff + 2usize <= TOTAL_MAP_BYTES {
              val = ((maps[aoff] as u64) << 8u64) | (maps[aoff + 1usize] as u64)
            }
          }
          regs[dst] = val
          if val != arg { pc = ((hdr >> 32u64) & 65535u64) as usize } else { pc = pc + 3usize }
          continue
        }
        if qop == QOP_F_LDXH_BE16_JEQK {
          steps = steps + 3u64
          let addr: u64 = wrapping_add(regs[src], sext16_u64((hdr >> 16u64) & 65535u64))
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_PKT_ID {
            if aoff + 2usize <= pkt_len {
              val = ((pkt[aoff] as u64) << 8u64) | (pkt[aoff + 1usize] as u64)
            }
          } else if seg == SEG_STACK_ID {
            if aoff + 2usize <= STACK_SIZE {
              val = ((stack[aoff] as u64) << 8u64) | (stack[aoff + 1usize] as u64)
            }
          } else if seg == SEG_MAP_ID {
            if aoff + 2usize <= TOTAL_MAP_BYTES {
              val = ((maps[aoff] as u64) << 8u64) | (maps[aoff + 1usize] as u64)
            }
          }
          regs[dst] = val
          if val == arg { pc = ((hdr >> 32u64) & 65535u64) as usize } else { pc = pc + 3usize }
          continue
        }
        if qop == QOP_F_MOVX_RSHK {
          steps = steps + 2u64
          let sh: u64 = (hdr >> 16u64) & 63u64
          regs[dst] = regs[src] >> sh
          pc = pc + 2usize
          continue
        }
        if qop == QOP_F_LDXW_2 {
          steps = steps + 2u64
          let off1: usize = ((hdr >> 16u64) & 65535u64) as usize
          let off2: usize = ((hdr >> 32u64) & 65535u64) as usize
          let base: u64 = regs[1usize]
          let seg: u64 = base >> SEG_SHIFT
          if seg == SEG_CTX_ID {
            let a1: usize = ((base & SEG_OFF_MASK) as usize) + off1
            let a2: usize = ((base & SEG_OFF_MASK) as usize) + off2
            let v1: u64 = if a1 == 0usize || a1 == 8usize { SEG_PKT_BASE } else if a1 == 4usize { SEG_PKT_BASE + (pkt_len as u64) } else if a1 == 12usize { ifindex } else { 0u64 }
            let v2: u64 = if a2 == 0usize || a2 == 8usize { SEG_PKT_BASE } else if a2 == 4usize { SEG_PKT_BASE + (pkt_len as u64) } else if a2 == 12usize { ifindex } else { 0u64 }
            regs[dst] = v1
            regs[src] = v2
            pc = pc + 2usize
            continue
          }
          // Non-CTX fallback: execute single step via slow path
          steps = steps - 1u64
          let npc: usize = ebpf_exec_slow_step(p_raw, pc, pkt, pkt_len, ifindex, regs, stack, maps, act_box)
          if npc > prog_len { act = act_box[0usize]; break }
          pc = npc
          continue
        }
        if qop == QOP_F_ANDK_LSHK {
          steps = steps + 2u64
          let sh: u64 = (hdr >> 16u64) & 63u64
          regs[dst] = (regs[dst] & arg) << sh
          pc = pc + 2usize
          continue
        }
        if qop == QOP_F_BE16_JNEK {
          steps = steps + 2u64
          let v: u64 = bswap16(regs[dst])
          regs[dst] = v
          if v != arg { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 2usize }
          continue
        }
        if qop == QOP_F_BE16_JEQK {
          steps = steps + 2u64
          let v: u64 = bswap16(regs[dst])
          regs[dst] = v
          if v == arg { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 2usize }
          continue
        }
        if qop == QOP_F_LDXH_BE16 {
          steps = steps + 2u64
          let addr: u64 = wrapping_add(regs[src], arg)
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_PKT_ID {
            if aoff + 2usize <= pkt_len {
              val = ((pkt[aoff] as u64) << 8u64) | (pkt[aoff + 1usize] as u64)
            }
          } else if seg == SEG_STACK_ID {
            if aoff + 2usize <= STACK_SIZE {
              val = ((stack[aoff] as u64) << 8u64) | (stack[aoff + 1usize] as u64)
            }
          } else if seg == SEG_MAP_ID {
            if aoff + 2usize <= TOTAL_MAP_BYTES {
              val = ((maps[aoff] as u64) << 8u64) | (maps[aoff + 1usize] as u64)
            }
          }
          regs[dst] = val
          pc = pc + 2usize
          continue
        }
        if qop == QOP_F_LDXB_JNEK {
          steps = steps + 2u64
          let addr: u64 = wrapping_add(regs[src], sext16_u64((hdr >> 16u64) & 65535u64))
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_PKT_ID {
            if aoff < pkt_len { val = pkt[aoff] as u64 }
          } else if seg == SEG_STACK_ID {
            if aoff < STACK_SIZE { val = stack[aoff] as u64 }
          } else if seg == SEG_MAP_ID {
            if aoff < TOTAL_MAP_BYTES { val = maps[aoff] as u64 }
          }
          regs[dst] = val
          if val != arg { pc = ((hdr >> 32u64) & 65535u64) as usize } else { pc = pc + 2usize }
          continue
        }
        if qop == QOP_F_LDXB_JEQK {
          steps = steps + 2u64
          let addr: u64 = wrapping_add(regs[src], sext16_u64((hdr >> 16u64) & 65535u64))
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_PKT_ID {
            if aoff < pkt_len { val = pkt[aoff] as u64 }
          } else if seg == SEG_STACK_ID {
            if aoff < STACK_SIZE { val = stack[aoff] as u64 }
          } else if seg == SEG_MAP_ID {
            if aoff < TOTAL_MAP_BYTES { val = maps[aoff] as u64 }
          }
          regs[dst] = val
          if val == arg { pc = ((hdr >> 32u64) & 65535u64) as usize } else { pc = pc + 2usize }
          continue
        }
        if qop == QOP_F_ADDK_JGTX {
          steps = steps + 2u64
          let v: u64 = wrapping_add(regs[dst], arg)
          regs[dst] = v
          if v > regs[src] { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 2usize }
          continue
        }
        if qop == QOP_F_MOVX_ADDK {
          steps = steps + 2u64
          regs[dst] = wrapping_add(regs[src], arg)
          pc = pc + 2usize
          continue
        }
        if qop == QOP_F_MOVK_EXIT {
          steps = steps + 2u64
          regs[dst] = arg
          act = regs[0usize]
          break
        }
        if qop == QOP_F_LDXB_ANDK {
          steps = steps + 2u64
          let addr: u64 = wrapping_add(regs[src], sext16_u64((hdr >> 16u64) & 65535u64))
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_PKT_ID {
            if aoff < pkt_len { val = pkt[aoff] as u64 }
          } else if seg == SEG_STACK_ID {
            if aoff < STACK_SIZE { val = stack[aoff] as u64 }
          } else if seg == SEG_MAP_ID {
            if aoff < TOTAL_MAP_BYTES { val = maps[aoff] as u64 }
          }
          regs[dst] = val & arg
          pc = pc + 2usize
          continue
        }
        if qop == QOP_F_LDXW_BE32 {
          steps = steps + 2u64
          let addr: u64 = wrapping_add(regs[src], arg)
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_PKT_ID {
            if aoff + 4usize <= pkt_len { val = load_be32(pkt, aoff) as u64 }
          } else if seg == SEG_STACK_ID {
            if aoff + 4usize <= STACK_SIZE { val = load_be32(stack, aoff) as u64 }
          } else if seg == SEG_MAP_ID {
            if aoff + 4usize <= TOTAL_MAP_BYTES { val = load_be32(maps, aoff) as u64 }
          }
          regs[dst] = val
          pc = pc + 2usize
          continue
        }

        steps = steps + 1u64
        if qop == QOP_LDXW {
          let addr: u64 = wrapping_add(regs[src], arg)
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_CTX_ID {
            if aoff == 0usize || aoff == 8usize { val = SEG_PKT_BASE }
            else if aoff == 4usize { val = SEG_PKT_BASE + (pkt_len as u64) }
            else if aoff == 12usize { val = ifindex }
          } else if seg == SEG_PKT_ID {
            if aoff + 4usize <= pkt_len { val = load_le32(pkt, aoff) as u64 }
          } else if seg == SEG_STACK_ID {
            if aoff + 4usize <= STACK_SIZE { val = load_le32(stack, aoff) as u64 }
          } else if seg == SEG_MAP_ID {
            if aoff + 4usize <= TOTAL_MAP_BYTES { val = load_le32(maps, aoff) as u64 }
          }
          regs[dst] = val
          pc = pc + 1usize
          continue
        }
        if qop == QOP_LDXB {
          let addr: u64 = wrapping_add(regs[src], arg)
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_PKT_ID {
            if aoff < pkt_len { val = pkt[aoff] as u64 }
          } else if seg == SEG_STACK_ID {
            if aoff < STACK_SIZE { val = stack[aoff] as u64 }
          } else if seg == SEG_MAP_ID {
            if aoff < TOTAL_MAP_BYTES { val = maps[aoff] as u64 }
          }
          regs[dst] = val
          pc = pc + 1usize
          continue
        }
        if qop == QOP_LDXH {
          let addr: u64 = wrapping_add(regs[src], arg)
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_PKT_ID {
            if aoff + 2usize <= pkt_len {
              val = (pkt[aoff] as u64) | ((pkt[aoff + 1usize] as u64) << 8u64)
            }
          } else if seg == SEG_STACK_ID {
            if aoff + 2usize <= STACK_SIZE {
              val = (stack[aoff] as u64) | ((stack[aoff + 1usize] as u64) << 8u64)
            }
          } else if seg == SEG_MAP_ID {
            if aoff + 2usize <= TOTAL_MAP_BYTES {
              val = (maps[aoff] as u64) | ((maps[aoff + 1usize] as u64) << 8u64)
            }
          }
          regs[dst] = val
          pc = pc + 1usize
          continue
        }
        if qop == QOP_JMP_JGT_X {
          if regs[dst] > regs[src] { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_ALU64_MOV_X {
          regs[dst] = regs[src]
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ALU64_MOV_K {
          regs[dst] = arg
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ALU64_ADD_K {
          regs[dst] = wrapping_add(regs[dst], arg)
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ALU64_ADD_X {
          regs[dst] = wrapping_add(regs[dst], regs[src])
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ALU64_AND_K {
          regs[dst] = regs[dst] & arg
          pc = pc + 1usize
          continue
        }
        if qop == QOP_JMP_JNE_K {
          if regs[dst] != arg { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_JMP_JEQ_K {
          if regs[dst] == arg { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_JMP_EXIT {
          act = regs[0usize]
          break
        }
        if qop == QOP_JMP_JA {
          pc = ((hdr >> 16u64) & 65535u64) as usize
          continue
        }
        if qop == QOP_ALU64_LSH_K {
          regs[dst] = regs[dst] << (arg & 63u64)
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ALU64_RSH_K {
          regs[dst] = regs[dst] >> (arg & 63u64)
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ALU64_AND_X {
          regs[dst] = regs[dst] & regs[src]
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ALU64_SUB_K {
          regs[dst] = wsub64(regs[dst], arg)
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ALU64_SUB_X {
          regs[dst] = wsub64(regs[dst], regs[src])
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ALU64_OR_K {
          regs[dst] = regs[dst] | arg
          pc = pc + 1usize
          continue
        }
        if qop == QOP_JMP_JGT_K {
          if regs[dst] > arg { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_JMP_JGE_K {
          if regs[dst] >= arg { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_JMP_JLT_K {
          if regs[dst] < arg { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_JMP_JLE_K {
          if regs[dst] <= arg { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_JMP_JSET_K {
          if (regs[dst] & arg) != 0u64 { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_ALU64_JEQ_X {
          if regs[dst] == regs[src] { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_JMP_JLT_X {
          if regs[dst] < regs[src] { pc = ((hdr >> 16u64) & 65535u64) as usize } else { pc = pc + 1usize }
          continue
        }
        if qop == QOP_END_BE16 {
          regs[dst] = bswap16(regs[dst])
          pc = pc + 1usize
          continue
        }
        if qop == QOP_END_BE32 {
          regs[dst] = bswap32(regs[dst])
          pc = pc + 1usize
          continue
        }
        if qop == QOP_LDXDW {
          let addr: u64 = wrapping_add(regs[src], arg)
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let mut val: u64 = 0u64
          if seg == SEG_STACK_ID {
            if aoff + 8usize <= STACK_SIZE {
              val = (load_le32(stack, aoff) as u64) | ((load_le32(stack, aoff + 4usize) as u64) << 32u64)
            }
          } else if seg == SEG_PKT_ID {
            if aoff + 8usize <= pkt_len {
              val = (load_le32(pkt, aoff) as u64) | ((load_le32(pkt, aoff + 4usize) as u64) << 32u64)
            }
          } else if seg == SEG_MAP_ID {
            if aoff + 8usize <= TOTAL_MAP_BYTES {
              val = (load_le32(maps, aoff) as u64) | ((load_le32(maps, aoff + 4usize) as u64) << 32u64)
            }
          }
          regs[dst] = val
          pc = pc + 1usize
          continue
        }
        if qop == QOP_STX_DW {
          let addr: u64 = wrapping_add(regs[dst], arg)
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let val: u64 = regs[src]
          if seg == SEG_STACK_ID {
            if aoff + 8usize <= STACK_SIZE {
              store_le32(stack, aoff, (val & U32_MASK) as u32)
              store_le32(stack, aoff + 4usize, (val >> 32u64) as u32)
            }
          } else if seg == SEG_MAP_ID {
            if aoff + 8usize <= TOTAL_MAP_BYTES {
              store_le32(maps, aoff, (val & U32_MASK) as u32)
              store_le32(maps, aoff + 4usize, (val >> 32u64) as u32)
            }
          }
          pc = pc + 1usize
          continue
        }
        if qop == QOP_STX_W {
          let addr: u64 = wrapping_add(regs[dst], arg)
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          let val: u32 = (regs[src] & U32_MASK) as u32
          if seg == SEG_STACK_ID {
            if aoff + 4usize <= STACK_SIZE { store_le32(stack, aoff, val) }
          } else if seg == SEG_MAP_ID {
            if aoff + 4usize <= TOTAL_MAP_BYTES { store_le32(maps, aoff, val) }
          }
          pc = pc + 1usize
          continue
        }
        if qop == QOP_ST_W {
          let off_s: u64 = sext16_u64((hdr >> 16u64) & 65535u64)
          let addr: u64 = wrapping_add(regs[dst], off_s)
          let seg: u64 = addr >> SEG_SHIFT
          let aoff: usize = (addr & SEG_OFF_MASK) as usize
          if seg == SEG_STACK_ID {
            if aoff + 4usize <= STACK_SIZE { store_le32(stack, aoff, (arg & U32_MASK) as u32) }
          } else if seg == SEG_MAP_ID {
            if aoff + 4usize <= TOTAL_MAP_BYTES { store_le32(maps, aoff, (arg & U32_MASK) as u32) }
          }
          pc = pc + 1usize
          continue
        }
        if qop == QOP_LD_IMM64 {
          regs[dst] = arg
          pc = pc + 2usize
          continue
        }

        let npc: usize = ebpf_exec_slow_step(p_raw, pc, pkt, pkt_len, ifindex, regs, stack, maps, act_box)
        if npc > prog_len {
          act = act_box[0usize]
          break
        }
        pc = npc
      }

      if pc >= prog_len { act = regs[0usize] }
      if act == XDP_PASS { pass_c = pass_c + 1u64 }
      else if act == XDP_DROP { drop_c = drop_c + 1u64 }
      else { other_c = other_c + 1u64 }
      tot_insns = tot_insns + steps
      let tag: u64 = splitmix64(wrapping_add(((idx as u64) << 4u64) | (act & 15u64), wrapping_mul(pid as u64, 2654435761u64)))
      sum_h = wrapping_add(sum_h, tag)
      xor_h = xor_h ^ tag
      if prog_sel < 0i32 {
        cur_pid = cur_pid + 1usize
        if cur_pid == NUM_CORPUS_PROGS { cur_pid = 0usize }
      }
      idx = idx + 1usize
    }

    out_res[0usize] = pass_c
    out_res[1usize] = drop_c
    out_res[2usize] = other_c
    out_res[3usize] = tot_insns
    out_res[4usize] = sum_h
    out_res[5usize] = xor_h
  }
}

fn run_bench(count: usize, jobs: usize, prog_sel: i32, color: bool) -> i32 {
  region br {
    // Load and statically verify ALL 6 corpus programs before running a single packet
    let mut raw = alloc<u8>(MAX_BYTECODE_BYTES) in br
    let mut all_words = alloc<u64>(NUM_CORPUS_PROGS * 128usize) in br
    let mut dec_hdr = alloc<u64>(NUM_CORPUS_PROGS * 128usize) in br
    let mut dec_arg = alloc<u64>(NUM_CORPUS_PROGS * 128usize) in br
    let mut prog_offs = alloc<usize>(NUM_CORPUS_PROGS) in br
    let mut prog_lens = alloc<usize>(NUM_CORPUS_PROGS) in br
    let mut tmp_words = alloc<u64>(MAX_INSNS) in br
    let mut meta = alloc<u64>(4usize) in br
    let mut cur_off: usize = 0usize

    for pid in 0usize..NUM_CORPUS_PROGS {
      let rlen: usize = build_corpus_prog(pid, raw)
      let vrc: i32 = verify_ebpf_bytecode(raw, rlen, tmp_words, meta)
      if vrc != VERIFY_OK {
        stderr_str("phase_ebpf bench: corpus verify failed ")
        stderr_str(err_name(vrc))
        stderr_str("\n")
        return 1i32
      }
      let plen: usize = meta[0usize] as usize
      if cur_off > all_words.len() || plen > all_words.len() - cur_off || cur_off > dec_hdr.len() || plen > dec_hdr.len() - cur_off || cur_off > dec_arg.len() || plen > dec_arg.len() - cur_off {
        stderr_str("phase_ebpf bench: corpus exceeds buffer\n")
        return 1i32
      }
      prog_offs[pid] = cur_off
      prog_lens[pid] = plen
      for k in 0usize..plen { all_words[cur_off + k] = tmp_words[k] }
      predecode_ebpf_prog(all_words, cur_off, plen, dec_hdr, dec_arg)
      cur_off = cur_off + plen
    }

    // Build deterministic 4,096-packet realistic RX ring + map table
    let mut ring_buf = alloc<u8>(RING_PKTS * RING_STRIDE) in br
    let mut ring_lens = alloc<usize>(RING_PKTS) in br
    let mut maps_init = alloc<u8>(TOTAL_MAP_BYTES) in br
    build_packet_ring(ring_buf, ring_lens)
    init_default_maps(maps_init)

    let n_chunks: usize = if jobs <= 1usize { 1usize } else if count < 256usize { count } else { 256usize }
    let mut c_pass = alloc<u64>(n_chunks) in br
    let mut c_drop = alloc<u64>(n_chunks) in br
    let mut c_other = alloc<u64>(n_chunks) in br
    let mut c_insns = alloc<u64>(n_chunks) in br
    let mut c_sum = alloc<u64>(n_chunks) in br
    let mut c_xor = alloc<u64>(n_chunks) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut res = alloc<u64>(6usize) in br
      bench_worker_range(0usize, count, prog_sel, all_words, dec_hdr, dec_arg, prog_offs, prog_lens, ring_buf, ring_lens, maps_init, res)
      c_pass[0usize] = res[0usize]
      c_drop[0usize] = res[1usize]
      c_other[0usize] = res[2usize]
      c_insns[0usize] = res[3usize]
      c_sum[0usize] = res[4usize]
      c_xor[0usize] = res[5usize]
    } else {
      #tile(256)
      par for c in 0usize..n_chunks {
        let s: usize = (c * count) / n_chunks
        let e: usize = ((c + 1usize) * count) / n_chunks
        region cr {
          let mut res = alloc<u64>(6usize) in cr
          bench_worker_range(s, e, prog_sel, all_words, dec_hdr, dec_arg, prog_offs, prog_lens, ring_buf, ring_lens, maps_init, res)
          c_pass[c] = res[0usize]
          c_drop[c] = res[1usize]
          c_other[c] = res[2usize]
          c_insns[c] = res[3usize]
          c_sum[c] = res[4usize]
          c_xor[c] = res[5usize]
        }
      }
    }
    let t1: u64 = now_ns()

    let mut tot_pass: u64 = 0u64
    let mut tot_drop: u64 = 0u64
    let mut tot_other: u64 = 0u64
    let mut tot_insns: u64 = 0u64
    let mut tot_sum: u64 = 0u64
    let mut tot_xor: u64 = 0u64
    for c in 0usize..n_chunks {
      tot_pass = tot_pass + c_pass[c]
      tot_drop = tot_drop + c_drop[c]
      tot_other = tot_other + c_other[c]
      tot_insns = tot_insns + c_insns[c]
      tot_sum = wrapping_add(tot_sum, c_sum[c])
      tot_xor = tot_xor ^ c_xor[c]
    }

    let elapsed_ns: u64 = if t1 > t0 { t1 - t0 } else { 1u64 }
    let ms_100: u64 = (elapsed_ns + 5000u64) / 10000u64
    // Mpps * 100 = (count * 100_000) / elapsed_ns
    let mpps_100: u64 = ((count as u64) * 100000u64) / elapsed_ns
    let dig: u64 = splitmix64(fnv1a_u64(fnv1a_u64(tot_sum, tot_xor), tot_insns ^ (tot_pass << 32u64) ^ tot_drop))

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("BENCH OK"); stdout_esc(color, "[0m")
    stdout_str(" engine=phase")
    stdout_str(" pkts="); stdout_u64(count as u64)
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" inner_ms="); stdout_fixed2(ms_100)
    stdout_str(" mpps="); stdout_fixed2(mpps_100)
    stdout_str(" pass="); stdout_u64(tot_pass)
    stdout_str(" drop="); stdout_u64(tot_drop)
    stdout_str(" other="); stdout_u64(tot_other)
    stdout_str(" insns="); stdout_u64(tot_insns)
    stdout_str(" digest="); stdout_hex_u64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_corpus(color: bool) -> i32 {
  region cr {
    let mut raw = alloc<u8>(MAX_BYTECODE_BYTES) in cr
    let mut words = alloc<u64>(MAX_INSNS) in cr
    let mut meta = alloc<u64>(4usize) in cr
    let mut ring_buf = alloc<u8>(RING_PKTS * RING_STRIDE) in cr
    let mut ring_lens = alloc<usize>(RING_PKTS) in cr
    let mut maps = alloc<u8>(TOTAL_MAP_BYTES) in cr
    let mut regs = alloc<u64>(16usize) in cr
    let mut stack = alloc<u8>(STACK_SIZE) in cr
    let mut insns = alloc<u64>(1usize) in cr
    let mut exp_err = alloc<i32>(1usize) in cr
    build_packet_ring(ring_buf, ring_lens)
    init_default_maps(maps)

    let mut dig: u64 = fnv1a_init()
    let mut verified_ok: u64 = 0u64
    let mut neg_rejected: u64 = 0u64

    for pid in 0usize..NUM_CORPUS_PROGS {
      let rlen: usize = build_corpus_prog(pid, raw)
      let vrc: i32 = verify_ebpf_bytecode(raw, rlen, words, meta)
      if vrc != VERIFY_OK {
        stderr_str("phase_ebpf corpus: unexpected verify fail\n")
        return 1i32
      }
      verified_ok = verified_ok + 1u64
      let plen: usize = meta[0usize] as usize
      let mut p_c: u64 = 0u64
      let mut d_c: u64 = 0u64
      for i in 0usize..256usize {
        let act: u64 = ebpf_exec(words, 0usize, plen, ring_buf, i * RING_STRIDE, ring_lens[i], (i & 63usize) as u64, maps, regs, stack, insns)
        if act == XDP_PASS { p_c = p_c + 1u64 } else if act == XDP_DROP { d_c = d_c + 1u64 }
        dig = fnv1a_u64(dig, act ^ ((pid as u64) << 8u64))
      }
      stdout_str("  prog "); stdout_str(corpus_prog_name(pid))
      stdout_str(" insns="); stdout_u64(plen as u64)
      stdout_str(" states="); stdout_u64(meta[2usize])
      stdout_str(" max_stack="); stdout_u64(meta[3usize])
      stdout_str(" pass="); stdout_u64(p_c)
      stdout_str(" drop="); stdout_u64(d_c)
      stdout_str("\n")
    }

    for nid in 0usize..NUM_NEG_PROGS {
      let nlen: usize = build_neg_prog(nid, raw, exp_err)
      let vrc: i32 = verify_ebpf_bytecode(raw, nlen, words, meta)
      if vrc != exp_err[0usize] {
        stderr_str("phase_ebpf corpus: negative control mismatch\n")
        return 1i32
      }
      neg_rejected = neg_rejected + 1u64
      dig = fnv1a_u64(dig, (-vrc) as u64)
    }

    stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;74;222;128m")
    stdout_str("CORPUS OK"); stdout_esc(color, "[0m")
    stdout_str(" verified="); stdout_u64(verified_ok)
    stdout_str(" rejected_unsafe="); stdout_u64(neg_rejected)
    stdout_str(" digest="); stdout_hex_u64(splitmix64(dig))
    stdout_str("\n")
    0i32
  }
}

// ============================================================================
// 10. CLI Main Entry Point
// ============================================================================

fn lookup_prog_name(buf: &[u8], len: usize, out_is_neg: &mut [u8]) -> i32 {
  out_is_neg[0usize] = 0u8
  for i in 0usize..NUM_CORPUS_PROGS {
    if arg_eq(buf, len, corpus_prog_name(i)) { return i as i32 }
  }
  for i in 0usize..NUM_NEG_PROGS {
    if arg_eq(buf, len, neg_prog_name(i)) {
      out_is_neg[0usize] = 1u8
      return i as i32
    }
  }
  -1i32
}

fn print_help(color: bool) -> () {
  stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
  stdout_str("phase_ebpf"); stdout_esc(color, "[0m")
  stdout_str(" - Pure-Phase RFC 9669 eBPF Static Verifier & 64-bit XDP VM\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_ebpf selftest [--no-color]\n")
  stdout_str("  phase_ebpf corpus   [--no-color]\n")
  stdout_str("  phase_ebpf verify   (--prog <name> | --hex <hex> | --file <path>) [--no-color]\n")
  stdout_str("  phase_ebpf run      (--prog <name> | --hex <hex> | --file <path>) [--pkt-hex <hex> | --pkt-file <path>] [--ifindex <n>] [--no-color]\n")
  stdout_str("  phase_ebpf bench    [--count <N>] [--jobs <1|15|par>] [--prog <all|name>] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(65536usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr
    let mut cmd_len: usize = 0usize
    let mut prog_name = alloc<u8>(128usize) in mr
    let mut prog_name_len: usize = 0usize
    let mut has_prog: bool = false
    let mut hex_buf = alloc<u8>(65536usize) in mr
    let mut hex_len: usize = 0usize
    let mut has_hex: bool = false
    let mut file_path = alloc<u8>(4096usize) in mr
    let mut has_file: bool = false
    let mut pkt_hex = alloc<u8>(16384usize) in mr
    let mut pkt_hex_len: usize = 0usize
    let mut has_pkt_hex: bool = false
    let mut pkt_file = alloc<u8>(4096usize) in mr
    let mut has_pkt_file: bool = false

    let mut count: usize = 1000000usize
    let mut jobs: usize = 15usize
    let mut ifindex: u64 = 1u64
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let n_i: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if n_i < 0i64 { 0usize } else { n_i as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--prog") {
        if ai + 1usize >= argc { stderr_str("phase_ebpf: --prog requires a name\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, prog_name)
        if vn <= 0i64 || (vn as usize) >= 128usize { stderr_str("phase_ebpf: invalid --prog\n"); return 2i32 }
        prog_name_len = vn as usize
        has_prog = true
      } else if arg_eq(tmp, n, "--hex") {
        if ai + 1usize >= argc { stderr_str("phase_ebpf: --hex requires hex bytecode\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, hex_buf)
        if vn < 0i64 { stderr_str("phase_ebpf: invalid --hex\n"); return 2i32 }
        hex_len = vn as usize
        has_hex = true
      } else if arg_eq(tmp, n, "--file") {
        if ai + 1usize >= argc { stderr_str("phase_ebpf: --file requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, file_path)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_ebpf: invalid --file\n"); return 2i32 }
        file_path[vn as usize] = 0u8
        has_file = true
      } else if arg_eq(tmp, n, "--pkt-hex") {
        if ai + 1usize >= argc { stderr_str("phase_ebpf: --pkt-hex requires hex bytes\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, pkt_hex)
        if vn < 0i64 { stderr_str("phase_ebpf: invalid --pkt-hex\n"); return 2i32 }
        pkt_hex_len = vn as usize
        has_pkt_hex = true
      } else if arg_eq(tmp, n, "--pkt-file") {
        if ai + 1usize >= argc { stderr_str("phase_ebpf: --pkt-file requires a path\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, pkt_file)
        if vn <= 0i64 || (vn as usize) >= 4095usize { stderr_str("phase_ebpf: invalid --pkt-file\n"); return 2i32 }
        pkt_file[vn as usize] = 0u8
        has_pkt_file = true
      } else if arg_eq(tmp, n, "--count") {
        if ai + 1usize >= argc { stderr_str("phase_ebpf: --count requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv <= 0i64 { stderr_str("phase_ebpf: --count must be > 0\n"); return 2i32 }
        count = pv as usize
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_ebpf: --jobs requires 1, 15, or par\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let vlen: usize = if vn < 0i64 { 0usize } else { vn as usize }
        if arg_eq(tmp, vlen, "par") {
          jobs = 15usize
        } else {
          let pv: i64 = parse_u64_ascii(tmp, 0usize, vlen)
          if pv <= 0i64 || pv > 256i64 { stderr_str("phase_ebpf: --jobs must be 1..256 or par\n"); return 2i32 }
          jobs = pv as usize
        }
      } else if arg_eq(tmp, n, "--ifindex") {
        if ai + 1usize >= argc { stderr_str("phase_ebpf: --ifindex requires an integer\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = parse_u64_ascii(tmp, 0usize, if vn < 0i64 { 0usize } else { vn as usize })
        if pv < 0i64 || pv > 65535i64 { stderr_str("phase_ebpf: --ifindex must be 0..65535\n"); return 2i32 }
        ifindex = pv as u64
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_ebpf: unknown flag (try --help)\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n >= 64usize { stderr_str("phase_ebpf: unknown command\n"); return 2i32 }
        for i in 0usize..n { cmd[i] = tmp[i] }
        cmd_len = n
      } else {
        stderr_str("phase_ebpf: unexpected positional argument\n")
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

    if arg_eq(cmd, cmd_len, "corpus") {
      return run_corpus(color)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      let mut prog_sel: i32 = -1i32
      if has_prog && !arg_eq(prog_name, prog_name_len, "all") {
        let mut is_neg = alloc<u8>(1usize) in mr
        let pid: i32 = lookup_prog_name(prog_name, prog_name_len, is_neg)
        if pid < 0i32 || is_neg[0usize] != 0u8 {
          stderr_str("phase_ebpf bench: unknown corpus program\n")
          return 2i32
        }
        prog_sel = pid
      }
      return run_bench(count, jobs, prog_sel, color)
    }

    if arg_eq(cmd, cmd_len, "verify") || arg_eq(cmd, cmd_len, "run") {
      let mut raw = alloc<u8>(MAX_BYTECODE_BYTES) in mr
      let mut raw_len: usize = 0usize
      let mut exp_err = alloc<i32>(1usize) in mr

      if has_prog {
        let mut is_neg = alloc<u8>(1usize) in mr
        let pid: i32 = lookup_prog_name(prog_name, prog_name_len, is_neg)
        if pid < 0i32 {
          stderr_str("phase_ebpf: unknown --prog name\n")
          return 2i32
        }
        if is_neg[0usize] != 0u8 {
          raw_len = build_neg_prog(pid as usize, raw, exp_err)
        } else {
          raw_len = build_corpus_prog(pid as usize, raw)
        }
      } else if has_hex {
        let dn: i64 = decode_hex_bytes(hex_buf, hex_len, raw, MAX_BYTECODE_BYTES)
        if dn <= 0i64 {
          stderr_str("phase_ebpf: REJECTED invalid --hex bytecode\n")
          return 1i32
        }
        raw_len = dn as usize
      } else if has_file {
        let fn_sz: i64 = read_file_all(file_path, raw, MAX_BYTECODE_BYTES)
        if fn_sz < 0i64 {
          stderr_str("phase_ebpf: REJECTED cannot read bytecode file\n")
          return 1i32
        }
        raw_len = fn_sz as usize
      } else {
        stderr_str("phase_ebpf: verify/run requires --prog, --hex, or --file\n")
        return 2i32
      }

      let mut words = alloc<u64>(MAX_INSNS) in mr
      let mut meta = alloc<u64>(4usize) in mr
      let vrc: i32 = verify_ebpf_bytecode(raw, raw_len, words, meta)
      if vrc != VERIFY_OK {
        stderr_str("phase_ebpf: VERIFY REJECTED ")
        stderr_str(err_name(vrc))
        stderr_str(" pc=")
        stderr_u64(meta[1usize])
        stderr_str("\n")
        return 1i32
      }

      let mut prog_dig: u64 = fnv1a_init()
      for i in 0usize..(meta[0usize] as usize) { prog_dig = fnv1a_u64(prog_dig, words[i]) }
      prog_dig = splitmix64(prog_dig)

      if arg_eq(cmd, cmd_len, "verify") {
        stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;74;222;128m")
        stdout_str("VERIFY OK"); stdout_esc(color, "[0m")
        stdout_str(" insns="); stdout_u64(meta[0usize])
        stdout_str(" states="); stdout_u64(meta[2usize])
        stdout_str(" max_stack="); stdout_u64(meta[3usize])
        stdout_str(" digest="); stdout_hex_u64(prog_dig)
        stdout_str("\n")
        return 0i32
      }

      // run: load packet (or default valid IPv4 TCP:443 packet) and execute verified VM
      let mut pkt = alloc<u8>(MAX_PKT_BYTES) in mr
      let mut pkt_len: usize = 0usize
      if has_pkt_hex {
        let pn: i64 = decode_hex_bytes(pkt_hex, pkt_hex_len, pkt, MAX_PKT_BYTES)
        if pn < 0i64 {
          stderr_str("phase_ebpf: REJECTED invalid --pkt-hex\n")
          return 1i32
        }
        pkt_len = pn as usize
      } else if has_pkt_file {
        let pn: i64 = read_file_all(pkt_file, pkt, MAX_PKT_BYTES)
        if pn < 0i64 {
          stderr_str("phase_ebpf: REJECTED cannot read --pkt-file\n")
          return 1i32
        }
        pkt_len = pn as usize
      } else {
        pkt_len = build_sample_packet(pkt, 0usize, 0u16, 69u8, 64u8, 6u8, 2u8, 12345u16, 443u16, 2u8, false, false, 0usize)
      }

      let mut maps = alloc<u8>(TOTAL_MAP_BYTES) in mr
      let mut regs = alloc<u64>(16usize) in mr
      let mut stack = alloc<u8>(STACK_SIZE) in mr
      let mut insn_cnt = alloc<u64>(1usize) in mr
      init_default_maps(maps)
      for i in 0usize..16usize { regs[i] = 0u64 }
      for i in 0usize..STACK_SIZE { stack[i] = 0u8 }

      let act: u64 = ebpf_exec(words, 0usize, meta[0usize] as usize, pkt, 0usize, pkt_len, ifindex, maps, regs, stack, insn_cnt)
      let run_dig: u64 = splitmix64(fnv1a_u64(fnv1a_u64(prog_dig, act), insn_cnt[0usize]))

      stdout_esc(color, "[1m"); stdout_esc(color, "[38;2;34;211;238m")
      stdout_str("RUN OK"); stdout_esc(color, "[0m")
      stdout_str(" action="); stdout_str(xdp_action_name(act))
      stdout_str(" r0="); stdout_u64(act)
      stdout_str(" insns="); stdout_u64(insn_cnt[0usize])
      stdout_str(" pkt_bytes="); stdout_u64(pkt_len as u64)
      stdout_str(" digest="); stdout_hex_u64(run_dig)
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_ebpf: unknown command (try --help)\n")
    2i32
  }
}
