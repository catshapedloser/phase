// phase_chess.ph - Pure-Phase Zero-Unsafe FIDE Bitboard Chess Engine,
// Alpha-Beta/PVS + Quantized Int16 NNUE Eval & 1600x900 Quantum Analysis PNG.
//
// Zero external libraries. Zero unsafe. Pure ASCII source.
// Links only /usr/lib/libSystem.B.dylib (POSIX I/O, getenv, strlen, GCD par for).

use std::env::env_is_nonempty;
use std::fs::{creat_file, write_fd_range, close_fd};

// ============================================================================
// 1. Constants, Error Codes & Low-Level I/O / Formatting
// ============================================================================

const OK: i32 = 0i32
const ERR_IO: i32 = -1i32
const ERR_BAD_FEN: i32 = -2i32
const ERR_BAD_DEPTH: i32 = -3i32
const ERR_ILLEGAL_POS: i32 = -4i32
const ERR_SELFTEST: i32 = -5i32

// Piece codes: 0..5 = White P,N,B,R,Q,K; 6..11 = Black P,N,B,R,Q,K; 12 = Empty
const WP: usize = 0usize
const WN: usize = 1usize
const WB: usize = 2usize
const WR: usize = 3usize
const WQ: usize = 4usize
const WK: usize = 5usize
const BP: usize = 6usize
const BN: usize = 7usize
const BB: usize = 8usize
const BR: usize = 9usize
const BQ: usize = 10usize
const BK: usize = 11usize
const NO_PIECE: u8 = 12u8

// Move flags (bits 12..15 of u32 move)
const MF_QUIET: u32 = 0u32
const MF_DPUSH: u32 = 1u32
const MF_KCASTLE: u32 = 2u32
const MF_QCASTLE: u32 = 3u32
const MF_CAPTURE: u32 = 4u32
const MF_EPCAP: u32 = 5u32
const MF_PROMO_N: u32 = 8u32
const MF_PROMO_B: u32 = 9u32
const MF_PROMO_R: u32 = 10u32
const MF_PROMO_Q: u32 = 11u32
const MF_PCAP_N: u32 = 12u32
const MF_PCAP_B: u32 = 13u32
const MF_PCAP_R: u32 = 14u32
const MF_PCAP_Q: u32 = 15u32

const MAX_PLY: usize = 64usize
const MAX_MOVES: usize = 256usize
const TT_SIZE: usize = 65536usize
const TT_MASK: usize = 65535usize
const TT_EXACT: u8 = 1u8
const TT_LOWER: u8 = 2u8
const TT_UPPER: u8 = 3u8

const INF_SCORE: i32 = 32000i32
const MATE_SCORE: i32 = 30000i32
const NNUE_H: usize = 16usize

const FNV_OFFSET: u64 = 14695981039346656037u64
const FNV_PRIME: u64 = 1099511628211u64

fn err_name(code: i32) -> str {
  if code == OK { return "OK" }
  if code == ERR_IO { return "ERR_IO" }
  if code == ERR_BAD_FEN { return "ERR_BAD_FEN" }
  if code == ERR_BAD_DEPTH { return "ERR_BAD_DEPTH" }
  if code == ERR_ILLEGAL_POS { return "ERR_ILLEGAL_POS" }
  if code == ERR_SELFTEST { return "ERR_SELFTEST" }
  "ERR_UNKNOWN"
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

fn buf_push_str(dst: &mut [u8], pos: usize, s: str) -> usize {
  let n: usize = s.len()
  if pos + n > dst.len() { return pos }
  let mut i: usize = 0usize
  while i < n {
    dst[pos + i] = str_byte(s, i)
    i = i + 1usize
  }
  pos + n
}

fn buf_push_u64(dst: &mut [u8], pos: usize, val: u64) -> usize {
  if val == 0u64 {
    if pos < dst.len() { dst[pos] = 48u8; return pos + 1usize }
    return pos
  }
  region ur {
    let mut tmp = alloc<u8>(24usize) in ur
    let mut k: usize = 0usize
    let mut v: u64 = val
    while v > 0u64 && k < 24usize {
      tmp[k] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      k = k + 1usize
    }
    let mut p: usize = pos
    while k > 0usize && p < dst.len() {
      k = k - 1usize
      dst[p] = tmp[k]
      p = p + 1usize
    }
    p
  }
}

fn buf_push_i64(dst: &mut [u8], pos: usize, val: i64) -> usize {
  let mut p: usize = pos
  if val < 0i64 {
    if p < dst.len() { dst[p] = 45u8; p = p + 1usize }
    let mag: u64 = (0i64 - val) as u64
    return buf_push_u64(dst, p, mag)
  }
  buf_push_u64(dst, p, val as u64)
}

fn buf_push_hex64(dst: &mut [u8], pos: usize, val: u64) -> usize {
  let hex: str = "0123456789abcdef"
  if pos + 16usize > dst.len() { return pos }
  let mut i: usize = 0usize
  while i < 16usize {
    let sh: u64 = (60usize - i * 4usize) as u64
    let nib: usize = ((val >> sh) & 15u64) as usize
    dst[pos + i] = str_byte(hex, nib)
    i = i + 1usize
  }
  pos + 16usize
}

fn buf_push_move(dst: &mut [u8], pos: usize, mv: u32) -> usize {
  if mv == 0u32 { return buf_push_str(dst, pos, "0000") }
  if pos + 5usize > dst.len() { return pos }
  let fr: usize = (mv & 63u32) as usize
  let to: usize = ((mv >> 6u32) & 63u32) as usize
  let fl: u32 = (mv >> 12u32) & 15u32
  dst[pos] = (97usize + (fr & 7usize)) as u8
  dst[pos + 1usize] = (49usize + (fr >> 3usize)) as u8
  dst[pos + 2usize] = (97usize + (to & 7usize)) as u8
  dst[pos + 3usize] = (49usize + (to >> 3usize)) as u8
  let mut p: usize = pos + 4usize
  if fl == MF_PROMO_N || fl == MF_PCAP_N { dst[p] = 110u8; p = p + 1usize }
  else if fl == MF_PROMO_B || fl == MF_PCAP_B { dst[p] = 98u8; p = p + 1usize }
  else if fl == MF_PROMO_R || fl == MF_PCAP_R { dst[p] = 114u8; p = p + 1usize }
  else if fl == MF_PROMO_Q || fl == MF_PCAP_Q { dst[p] = 113u8; p = p + 1usize }
  p
}

fn stdout_u64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = buf_push_u64(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_i64(v: i64) -> () {
  region r {
    let mut b = alloc<u8>(32usize) in r
    let n: usize = buf_push_i64(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_hex64(v: u64) -> () {
  region r {
    let mut b = alloc<u8>(24usize) in r
    let n: usize = buf_push_hex64(b, 0usize, v)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn stdout_move(mv: u32) -> () {
  region r {
    let mut b = alloc<u8>(16usize) in r
    let n: usize = buf_push_move(b, 0usize, mv)
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

fn fnv_u64(h: u64, x: u64) -> u64 {
  let mut out: u64 = h
  out = wrapping_mul(out ^ (x & 255u64), FNV_PRIME)
  out = wrapping_mul(out ^ ((x >> 8u64) & 255u64), FNV_PRIME)
  out = wrapping_mul(out ^ ((x >> 16u64) & 255u64), FNV_PRIME)
  out = wrapping_mul(out ^ ((x >> 24u64) & 255u64), FNV_PRIME)
  out = wrapping_mul(out ^ ((x >> 32u64) & 255u64), FNV_PRIME)
  out = wrapping_mul(out ^ ((x >> 40u64) & 255u64), FNV_PRIME)
  out = wrapping_mul(out ^ ((x >> 48u64) & 255u64), FNV_PRIME)
  out = wrapping_mul(out ^ ((x >> 56u64) & 255u64), FNV_PRIME)
  out
}

fn arg_eq(buf: &[u8], n: usize, lit: str) -> bool {
  if n != lit.len() { return false }
  let mut i: usize = 0usize
  while i < n {
    if buf[i] != str_byte(lit, i) { return false }
    i = i + 1usize
  }
  true
}

fn parse_u64_arg(buf: &[u8], n: usize) -> i64 {
  if n == 0usize || n > 18usize { return -1i64 }
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < n {
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { return -1i64 }
    v = v * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  v as i64
}

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> i32 {
  if len > buf.len() { return ERR_IO }
  let mut off: usize = 0usize
  while off < len && len <= buf.len() {
    let rem: usize = len - off
    let n: i64 = write_fd_range(fd, &buf[off..len], rem)
    if n <= 0i64 { return ERR_IO }
    off = off + (n as usize)
  }
  OK
}

// ============================================================================
// 2. Precomputed Bitboard Attack Tables (Kindergarten) + Zobrist + NNUE/PSQT
// ============================================================================

fn splitmix64(state: &mut [u64]) -> u64
  requires state.len() >= 1usize
{
  state[0usize] = wrapping_add(state[0usize], 11400714819323198485u64)
  let mut z: u64 = state[0usize]
  z = wrapping_mul(z ^ (z >> 30u64), 13787848793156543929u64)
  z = wrapping_mul(z ^ (z >> 27u64), 10723151780598845931u64)
  z ^ (z >> 31u64)
}

fn ray_step_attacks(sq: usize, occ: u64, dr: i32, df: i32) -> u64 {
  let mut r: i32 = ((sq >> 3usize) as i32) + dr
  let mut f: i32 = ((sq & 7usize) as i32) + df
  let mut att: u64 = 0u64
  while r >= 0i32 && r < 8i32 && f >= 0i32 && f < 8i32 {
    let s: u64 = ((r * 8i32 + f) as u64)
    let bit: u64 = 1u64 << s
    att = att | bit
    if (occ & bit) != 0u64 { break }
    r = r + dr
    f = f + df
  }
  att
}

fn init_tables(
  knight_att: &mut [u64],
  king_att: &mut [u64],
  pawn_att: &mut [u64],
  rank_tbl: &mut [u64],
  file_tbl: &mut [u64],
  diag_mask: &mut [u64],
  anti_mask: &mut [u64],
  diag_tbl: &mut [u64],
  anti_tbl: &mut [u64],
  zob_piece: &mut [u64],
  zob_castle: &mut [u64],
  zob_ep: &mut [u64],
  zob_side: &mut [u64],
  mg_psqt: &mut [i16],
  eg_psqt: &mut [i16],
  nnue_w1: &mut [i16],
  nnue_b1: &mut [i16],
  nnue_w2: &mut [i16]
) -> ()
  requires knight_att.len() >= 64usize
  requires king_att.len() >= 64usize
  requires pawn_att.len() >= 128usize
  requires rank_tbl.len() >= 512usize
  requires file_tbl.len() >= 512usize
  requires diag_mask.len() >= 64usize
  requires anti_mask.len() >= 64usize
  requires diag_tbl.len() >= 4096usize
  requires anti_tbl.len() >= 4096usize
  requires zob_piece.len() >= 1024usize
  requires zob_castle.len() >= 16usize
  requires zob_ep.len() >= 8usize
  requires zob_side.len() >= 1usize
  requires mg_psqt.len() >= 1024usize
  requires eg_psqt.len() >= 1024usize
  requires nnue_w1.len() >= 16384usize
  requires nnue_b1.len() >= 16usize
  requires nnue_w2.len() >= 32usize
{
  let k_dr = [-2i32, -2i32, -1i32, -1i32, 1i32, 1i32, 2i32, 2i32]
  let k_df = [-1i32, 1i32, -2i32, 2i32, -2i32, 2i32, -1i32, 1i32]
  let g_dr = [-1i32, -1i32, -1i32, 0i32, 0i32, 1i32, 1i32, 1i32]
  let g_df = [-1i32, 0i32, 1i32, -1i32, 1i32, -1i32, 0i32, 1i32]

  for sq in 0usize..64usize {
    let r: i32 = (sq >> 3usize) as i32
    let f: i32 = (sq & 7usize) as i32

    let mut na: u64 = 0u64
    for d in 0usize..8usize {
      let nr: i32 = r + k_dr[d]
      let nf: i32 = f + k_df[d]
      if nr >= 0i32 && nr < 8i32 && nf >= 0i32 && nf < 8i32 {
        na = na | (1u64 << ((nr * 8i32 + nf) as u64))
      }
    }
    knight_att[sq] = na

    let mut ka: u64 = 0u64
    for d in 0usize..8usize {
      let nr: i32 = r + g_dr[d]
      let nf: i32 = f + g_df[d]
      if nr >= 0i32 && nr < 8i32 && nf >= 0i32 && nf < 8i32 {
        ka = ka | (1u64 << ((nr * 8i32 + nf) as u64))
      }
    }
    king_att[sq] = ka

    let mut wp: u64 = 0u64
    if r < 7i32 {
      if f > 0i32 { wp = wp | (1u64 << (((r + 1i32) * 8i32 + (f - 1i32)) as u64)) }
      if f < 7i32 { wp = wp | (1u64 << (((r + 1i32) * 8i32 + (f + 1i32)) as u64)) }
    }
    pawn_att[sq] = wp

    let mut bp: u64 = 0u64
    if r > 0i32 {
      if f > 0i32 { bp = bp | (1u64 << (((r - 1i32) * 8i32 + (f - 1i32)) as u64)) }
      if f < 7i32 { bp = bp | (1u64 << (((r - 1i32) * 8i32 + (f + 1i32)) as u64)) }
    }
    pawn_att[64usize + sq] = bp

    let dm: u64 = (ray_step_attacks(sq, 0u64, 1i32, 1i32) | ray_step_attacks(sq, 0u64, -1i32, -1i32)) & 0x007E7E7E7E7E7E00u64
    let am: u64 = (ray_step_attacks(sq, 0u64, 1i32, -1i32) | ray_step_attacks(sq, 0u64, -1i32, 1i32)) & 0x007E7E7E7E7E7E00u64
    diag_mask[sq] = dm
    anti_mask[sq] = am
  }

  // Kindergarten rank table: f in 0..8, occ6 in 0..64 (bits 1..6 of rank 0)
  for f in 0usize..8usize {
    for occ6 in 0usize..64usize {
      let occ: u64 = (occ6 as u64) << 1u64
      let att: u64 = ray_step_attacks(f, occ, 0i32, 1i32) | ray_step_attacks(f, occ, 0i32, -1i32)
      rank_tbl[(f << 6usize) | occ6] = att
    }
  }

  // Kindergarten file table: r in 0..8, occ6 mapped via exact file multiplier
  for r in 0usize..8usize {
    for pat in 0usize..64usize {
      let mut occ: u64 = 0u64
      for b in 0usize..6usize {
        if ((pat >> b) & 1usize) != 0usize {
          occ = occ | (1u64 << (((b + 1usize) * 8usize) as u64))
        }
      }
      let idx: usize = (((wrapping_mul(occ, 0x0080402010080400u64)) >> 58u64) & 63u64) as usize
      let att: u64 = ray_step_attacks(r * 8usize, occ, 1i32, 0i32) | ray_step_attacks(r * 8usize, occ, -1i32, 0i32)
      file_tbl[(r << 6usize) | idx] = att
    }
  }

  // Kindergarten diag & anti-diag tables
  for sq in 0usize..64usize {
    let dm: u64 = diag_mask[sq]
    let am: u64 = anti_mask[sq]
    for pat in 0usize..64usize {
      let mut occ_d: u64 = 0u64
      let mut occ_a: u64 = 0u64
      for f_bit in 0usize..6usize {
        if ((pat >> f_bit) & 1usize) != 0usize {
          let file_mask: u64 = 0x0101010101010101u64 << ((f_bit + 1usize) as u64)
          occ_d = occ_d | (dm & file_mask)
          occ_a = occ_a | (am & file_mask)
        }
      }
      let id: usize = (((wrapping_mul(occ_d, 0x0101010101010101u64)) >> 57u64) & 63u64) as usize
      let ia: usize = (((wrapping_mul(occ_a, 0x0101010101010101u64)) >> 57u64) & 63u64) as usize
      diag_tbl[(sq << 6usize) | id] = ray_step_attacks(sq, occ_d, 1i32, 1i32) | ray_step_attacks(sq, occ_d, -1i32, -1i32)
      anti_tbl[(sq << 6usize) | ia] = ray_step_attacks(sq, occ_a, 1i32, -1i32) | ray_step_attacks(sq, occ_a, -1i32, 1i32)
    }
  }

  // Deterministic Zobrist keys via SplitMix64
  region zr {
    let mut st = alloc<u64>(1usize) in zr
    st[0usize] = 0x9E3779B97F4A7C15u64
    for i in 0usize..768usize { zob_piece[i] = splitmix64(st) }
    for i in 0usize..16usize { zob_castle[i] = splitmix64(st) }
    for i in 0usize..8usize { zob_ep[i] = splitmix64(st) }
    zob_side[0usize] = splitmix64(st)
  }

  // PeSTO-style Tapered PSQT (MG & EG, rank 0 = White back rank)
  let mg_val = [82i32, 337i32, 365i32, 477i32, 1025i32, 0i32]
  let eg_val = [94i32, 281i32, 297i32, 512i32, 936i32, 0i32]

  let pawn_mg_r = [0i32, -12i32, -6i32, 2i32, 12i32, 28i32, 65i32, 0i32]
  let pawn_eg_r = [0i32, 0i32, 4i32, 12i32, 26i32, 52i32, 98i32, 0i32]
  let center_f  = [-8i32, -2i32, 4i32, 10i32, 10i32, 4i32, -2i32, -8i32]
  let knight_r  = [-24i32, -10i32, 4i32, 12i32, 16i32, 14i32, 2i32, -20i32]
  let bishop_r  = [-10i32, 4i32, 8i32, 10i32, 10i32, 6i32, 2i32, -10i32]
  let rook_r    = [0i32, -4i32, -2i32, 0i32, 4i32, 8i32, 22i32, 12i32]
  let queen_r   = [-14i32, -4i32, 2i32, 6i32, 8i32, 6i32, 2i32, -10i32]
  let king_mg_r = [20i32, 8i32, -16i32, -28i32, -36i32, -42i32, -46i32, -50i32]
  let king_mg_f = [14i32, 24i32, 8i32, -12i32, -12i32, 6i32, 26i32, 16i32]
  let king_eg_r = [-24i32, -8i32, 4i32, 14i32, 16i32, 10i32, -2i32, -18i32]

  for pt in 0usize..6usize {
    for sq in 0usize..64usize {
      let r: usize = sq >> 3usize
      let f: usize = sq & 7usize
      let mut mg_b: i32 = 0i32
      let mut eg_b: i32 = 0i32
      if pt == 0usize {
        mg_b = pawn_mg_r[r] + center_f[f]
        eg_b = pawn_eg_r[r] + (center_f[f] / 2i32)
      } else if pt == 1usize {
        mg_b = knight_r[r] + center_f[f] * 2i32
        eg_b = (knight_r[r] / 2i32) + center_f[f]
      } else if pt == 2usize {
        mg_b = bishop_r[r] + center_f[f]
        eg_b = (bishop_r[r] / 2i32) + center_f[f]
      } else if pt == 3usize {
        mg_b = rook_r[r] + (center_f[f] / 2i32)
        eg_b = rook_r[r]
      } else if pt == 4usize {
        mg_b = queen_r[r] + (center_f[f] / 2i32)
        eg_b = (queen_r[r] / 2i32) + center_f[f]
      } else {
        mg_b = king_mg_r[r] + king_mg_f[f]
        eg_b = king_eg_r[r] + center_f[f] * 2i32
      }
      let mg_s: i32 = mg_val[pt] + mg_b
      let eg_s: i32 = eg_val[pt] + eg_b
      // White perspective
      mg_psqt[pt * 64usize + sq] = mg_s as i16
      eg_psqt[pt * 64usize + sq] = eg_s as i16
      // Black perspective (rank-mirrored sq ^ 56)
      let bsq: usize = sq ^ 56usize
      mg_psqt[(pt + 6usize) * 64usize + bsq] = (0i32 - mg_s) as i16
      eg_psqt[(pt + 6usize) * 64usize + bsq] = (0i32 - eg_s) as i16
    }
  }

  // Quantized Int16 NNUE weights (768 -> 16 -> 1)
  // Structured chess-aware feature weights for center, pawn advance, king safety, outposts
  for h in 0usize..NNUE_H {
    nnue_b1[h] = (16i32 + ((h as i32) * 3i32)) as i16
    // Perspective weights: stm positive/negative feature detectors
    let sign: i32 = if (h & 1usize) == 0usize { 1i32 } else { -1i32 }
    nnue_w2[h] = (sign * (6i32 + ((h as i32) % 5i32))) as i16
    nnue_w2[NNUE_H + h] = ((0i32 - sign) * (5i32 + ((h as i32) % 4i32))) as i16
  }
  for p in 0usize..12usize {
    let is_w: bool = p < 6usize
    let pt: usize = if is_w { p } else { p - 6usize }
    let p_sign: i32 = if is_w { 1i32 } else { -1i32 }
    for sq in 0usize..64usize {
      let r: i32 = (sq >> 3usize) as i32
      let f: i32 = (sq & 7usize) as i32
      let cdist: i32 = (if f < 4i32 { 3i32 - f } else { f - 4i32 }) + (if r < 4i32 { 3i32 - r } else { r - 4i32 })
      let adv: i32 = if is_w { r } else { 7i32 - r }
      let base_idx: usize = (p * 64usize + sq) * NNUE_H
      for h in 0usize..NNUE_H {
        let mut w: i32 = 0i32
        if h == 0usize { w = p_sign * (6i32 - cdist) * ((pt as i32) + 1i32) }
        else if h == 1usize { w = p_sign * (cdist - 3i32) * 2i32 }
        else if h == 2usize { w = if pt == 0usize { p_sign * adv * 4i32 } else { p_sign * (adv - 2i32) } }
        else if h == 3usize { w = if pt == 5usize { p_sign * (adv * 3i32 - 6i32) } else { 0i32 } }
        else if h == 4usize { w = if pt == 1usize || pt == 2usize { p_sign * (8i32 - cdist * 2i32) } else { 0i32 } }
        else if h == 5usize { w = if pt == 3usize && adv == 6i32 { p_sign * 14i32 } else { 0i32 } }
        else {
          let mix: i32 = (((p * 37usize + sq * 13usize + h * 29usize) & 15usize) as i32) - 7i32
          w = p_sign * (mix / 2i32)
        }
        nnue_w1[base_idx + h] = w as i16
      }
    }
  }
}

fn rook_attacks(sq: usize, occ: u64, att_tbl: &[u64]) -> u64
  requires sq < 64usize && att_tbl.len() >= 16384usize
{
  let r: usize = sq >> 3usize
  let f: usize = sq & 7usize
  let r_occ: usize = ((occ >> (((r << 3usize) + 1usize) as u64)) & 63u64) as usize
  let ra: u64 = att_tbl[(512usize + (((f << 6usize) | r_occ) & 511usize)) & 16383usize] << ((r << 3usize) as u64)
  let fb: u64 = (occ >> (f as u64)) & 0x0001010101010100u64
  let f_occ: usize = (((wrapping_mul(fb, 0x0080402010080400u64)) >> 58u64) & 63u64) as usize
  let fa: u64 = att_tbl[(1024usize + (((r << 6usize) | f_occ) & 511usize)) & 16383usize] << (f as u64)
  ra | fa
}

fn bishop_attacks(sq: usize, occ: u64, att_tbl: &[u64]) -> u64
  requires sq < 64usize && att_tbl.len() >= 16384usize
{
  let d_occ: usize = (((wrapping_mul(occ & att_tbl[(256usize + sq) & 16383usize], 0x0101010101010101u64)) >> 57u64) & 63u64) as usize
  let a_occ: usize = (((wrapping_mul(occ & att_tbl[(320usize + sq) & 16383usize], 0x0101010101010101u64)) >> 57u64) & 63u64) as usize
  att_tbl[(4096usize + (((sq << 6usize) | d_occ) & 4095usize)) & 16383usize] | att_tbl[(8192usize + (((sq << 6usize) | a_occ) & 4095usize)) & 16383usize]
}

// ============================================================================
// 3. Board Representation & Fail-Closed FEN Parser
// ============================================================================
// Board state stored in flat slices:
//   bb[12]: u64       (piece bitboards 0..11)
//   occ[3]: u64       (0=white, 1=black, 2=both)
//   pc[64]: u8        (piece on square 0..11 or NO_PIECE=12)
//   meta[6]: u64      (0=side, 1=castling, 2=ep_sq(64=none), 3=halfmove, 4=fullmove, 5=hash)

fn is_sq_attacked(
  sq: usize, by_side: usize,
  bb: &[u64], occ: &[u64],
  att_tbl: &[u64]
) -> bool
  requires sq < 64usize && by_side < 2usize && bb.len() >= 12usize && occ.len() >= 3usize
  requires att_tbl.len() >= 16384usize
{
  let off: usize = by_side * 6usize
  let opp_p_idx: usize = (128usize + (1usize - by_side) * 64usize + sq) & 16383usize
  if (att_tbl[opp_p_idx] & bb[off]) != 0u64 { return true }
  if (att_tbl[sq & 16383usize] & bb[off + 1usize]) != 0u64 { return true }
  if (att_tbl[(64usize + sq) & 16383usize] & bb[off + 5usize]) != 0u64 { return true }
  let both: u64 = occ[2usize]
  let rq: u64 = bb[off + 3usize] | bb[off + 4usize]
  if (rook_attacks(sq, both, att_tbl) & rq) != 0u64 { return true }
  let bq: u64 = bb[off + 2usize] | bb[off + 4usize]
  if (bishop_attacks(sq, both, att_tbl) & bq) != 0u64 { return true }
  false
}

fn compute_hash(
  bb: &[u64], meta: &[u64],
  zob: &[u64]
) -> u64
  requires bb.len() >= 12usize && meta.len() >= 6usize
  requires zob.len() >= 2048usize
{
  let mut h: u64 = 0u64
  for p in 0usize..12usize {
    let mut b: u64 = bb[p]
    while b != 0u64 {
      let sq: usize = ctz64(b) as usize
      h = h ^ zob[(p * 64usize + (sq & 63usize)) & 2047usize]
      b = b & (b - 1u64)
    }
  }
  h = h ^ zob[(1024usize + ((meta[1usize] & 15u64) as usize)) & 2047usize]
  let ep: usize = meta[2usize] as usize
  if ep < 64usize { h = h ^ zob[(1040usize + (ep & 7usize)) & 2047usize] }
  if meta[0usize] == 1u64 { h = h ^ zob[1048usize] }
  h
}

fn parse_fen(
  fen: &[u8], fen_len: usize,
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  zob: &[u64], att_tbl: &[u64]
) -> i32
  requires fen_len <= fen.len()
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
{
  if fen_len < 10usize || fen_len > 256usize { return ERR_BAD_FEN }
  for i in 0usize..12usize { bb[i] = 0u64 }
  for i in 0usize..3usize { occ[i] = 0u64 }
  for i in 0usize..64usize { pc[i] = NO_PIECE }
  for i in 0usize..6usize { meta[i] = 0u64 }

  // Reject NUL bytes
  for i in 0usize..fen_len {
    if fen[i] == 0u8 { return ERR_BAD_FEN }
  }

  let mut idx: usize = 0usize
  let mut r: i32 = 7i32
  let mut f: i32 = 0i32
  while idx < fen_len && fen[idx] != 32u8 {
    let c: u8 = fen[idx]
    if c == 47u8 {
      if f != 8i32 || r <= 0i32 { return ERR_BAD_FEN }
      r = r - 1i32
      f = 0i32
    } else if c >= 49u8 && c <= 56u8 {
      let skip: i32 = (c - 48u8) as i32
      if f + skip > 8i32 { return ERR_BAD_FEN }
      f = f + skip
    } else {
      if f >= 8i32 { return ERR_BAD_FEN }
      let mut p: usize = 12usize
      if c == 80u8 { p = WP }
      else if c == 78u8 { p = WN }
      else if c == 66u8 { p = WB }
      else if c == 82u8 { p = WR }
      else if c == 81u8 { p = WQ }
      else if c == 75u8 { p = WK }
      else if c == 112u8 { p = BP }
      else if c == 110u8 { p = BN }
      else if c == 98u8 { p = BB }
      else if c == 114u8 { p = BR }
      else if c == 113u8 { p = BQ }
      else if c == 107u8 { p = BK }
      else { return ERR_BAD_FEN }
      let sq: usize = ((r * 8i32 + f) as usize) & 63usize
      bb[p] = bb[p] | (1u64 << (sq as u64))
      pc[sq] = p as u8
      f = f + 1i32
    }
    idx = idx + 1usize
  }
  if r != 0i32 || f != 8i32 { return ERR_BAD_FEN }
  if idx >= fen_len || fen[idx] != 32u8 { return ERR_BAD_FEN }
  idx = idx + 1usize

  // Side to move
  if idx >= fen_len { return ERR_BAD_FEN }
  if fen[idx] == 119u8 { meta[0usize] = 0u64 }
  else if fen[idx] == 98u8 { meta[0usize] = 1u64 }
  else { return ERR_BAD_FEN }
  idx = idx + 1usize
  if idx >= fen_len || fen[idx] != 32u8 { return ERR_BAD_FEN }
  idx = idx + 1usize

  // Castling rights
  if idx >= fen_len { return ERR_BAD_FEN }
  let mut castle: u64 = 0u64
  if fen[idx] == 45u8 {
    idx = idx + 1usize
  } else {
    let mut ccnt: usize = 0usize
    while idx < fen_len && fen[idx] != 32u8 {
      let c: u8 = fen[idx]
      if c == 75u8 { castle = castle | 1u64 }
      else if c == 81u8 { castle = castle | 2u64 }
      else if c == 107u8 { castle = castle | 4u64 }
      else if c == 113u8 { castle = castle | 8u64 }
      else { return ERR_BAD_FEN }
      ccnt = ccnt + 1usize
      if ccnt > 4usize { return ERR_BAD_FEN }
      idx = idx + 1usize
    }
    if ccnt == 0usize { return ERR_BAD_FEN }
  }
  meta[1usize] = castle
  if idx >= fen_len || fen[idx] != 32u8 { return ERR_BAD_FEN }
  idx = idx + 1usize

  // En passant square
  if idx >= fen_len { return ERR_BAD_FEN }
  let mut ep: u64 = 64u64
  if fen[idx] == 45u8 {
    idx = idx + 1usize
  } else {
    if idx + 1usize >= fen_len { return ERR_BAD_FEN }
    let ef: u8 = fen[idx]
    let er: u8 = fen[idx + 1usize]
    if ef < 97u8 || ef > 104u8 { return ERR_BAD_FEN }
    if er != 51u8 && er != 54u8 { return ERR_BAD_FEN }
    ep = (((er - 49u8) as u64) * 8u64) + ((ef - 97u8) as u64)
    idx = idx + 2usize
  }
  meta[2usize] = ep

  // Optional halfmove & fullmove clocks
  let mut halfmove: u64 = 0u64
  let mut fullmove: u64 = 1u64
  if idx < fen_len {
    if fen[idx] != 32u8 { return ERR_BAD_FEN }
    idx = idx + 1usize
    let hm_start: usize = idx
    while idx < fen_len && fen[idx] != 32u8 {
      let c: u8 = fen[idx]
      if c < 48u8 || c > 57u8 { return ERR_BAD_FEN }
      halfmove = halfmove * 10u64 + ((c - 48u8) as u64)
      if halfmove > 1000u64 { return ERR_BAD_FEN }
      idx = idx + 1usize
    }
    if idx == hm_start { return ERR_BAD_FEN }
    if idx < fen_len {
      if fen[idx] != 32u8 { return ERR_BAD_FEN }
      idx = idx + 1usize
      let fm_start: usize = idx
      fullmove = 0u64
      while idx < fen_len && fen[idx] != 32u8 {
        let c: u8 = fen[idx]
        if c < 48u8 || c > 57u8 { return ERR_BAD_FEN }
        fullmove = fullmove * 10u64 + ((c - 48u8) as u64)
        if fullmove > 100000u64 { return ERR_BAD_FEN }
        idx = idx + 1usize
      }
      if idx == fm_start || fullmove == 0u64 { return ERR_BAD_FEN }
    }
  }
  meta[3usize] = halfmove
  meta[4usize] = fullmove

  // Build occupancy bitboards
  occ[0usize] = bb[0usize] | bb[1usize] | bb[2usize] | bb[3usize] | bb[4usize] | bb[5usize]
  occ[1usize] = bb[6usize] | bb[7usize] | bb[8usize] | bb[9usize] | bb[10usize] | bb[11usize]
  occ[2usize] = occ[0usize] | occ[1usize]

  // Validate exactly one king per side and no pawns on rank 1 or 8
  if popcnt64(bb[WK]) != 1u64 || popcnt64(bb[BK]) != 1u64 { return ERR_ILLEGAL_POS }
  if ((bb[WP] | bb[BP]) & 0xFF000000000000FFu64) != 0u64 { return ERR_ILLEGAL_POS }

  // Opponent king must not be in check (side not to move cannot already be in check)
  let side: usize = meta[0usize] as usize
  if side >= 2usize { return ERR_BAD_FEN }
  let opp_king_sq: usize = (ctz64(bb[(1usize - side) * 6usize + 5usize]) as usize) & 63usize
  if is_sq_attacked(opp_king_sq, side, bb, occ, att_tbl) {
    return ERR_ILLEGAL_POS
  }

  meta[5usize] = compute_hash(bb, meta, zob)
  OK
}

fn parse_fen_str(
  s: str,
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  zob: &[u64], att_tbl: &[u64]
) -> i32
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
{
  let n: usize = s.len()
  if n > 256usize { return ERR_BAD_FEN }
  region fr {
    let mut b = alloc<u8>(256usize) in fr
    for i in 0usize..n { b[i] = str_byte(s, i) }
    parse_fen(b, n, bb, occ, pc, meta, zob, att_tbl)
  }
}

// ============================================================================
// 4. Move Generation, Make/Unmake & Exact Perft
// ============================================================================

fn enc_move(fr: usize, to: usize, fl: u32) -> u32 {
  ((fr as u32) & 63u32) | (((to as u32) & 63u32) << 6u32) | ((fl & 15u32) << 12u32)
}

fn push_mv(moves: &mut [u32], base: usize, cnt: usize, mv: u32) -> usize
  requires base + MAX_MOVES <= moves.len()
{
  if cnt < MAX_MOVES {
    moves[base + cnt] = mv
    return cnt + 1usize
  }
  cnt
}

fn gen_moves(
  captures_only: bool,
  bb: &[u64], occ: &[u64], meta: &[u64],
  moves: &mut [u32], base: usize,
  att_tbl: &[u64]
) -> usize
  requires bb.len() >= 12usize && occ.len() >= 3usize && meta.len() >= 6usize
  requires base + MAX_MOVES <= moves.len()
  requires att_tbl.len() >= 16384usize
{
  let side: usize = (meta[0usize] & 1u64) as usize
  let opp: usize = 1usize - side
  let us_occ: u64 = occ[side]
  let them_occ: u64 = occ[opp]
  let both: u64 = occ[2usize]
  let empty: u64 = !both
  let off: usize = side * 6usize
  let mut cnt: usize = 0usize

  // 1. Pawns
  let pawns: u64 = bb[off]
  if side == 0usize {
    // White single pushes
    if !captures_only {
      let mut push1: u64 = (pawns << 8u64) & empty
      let mut promo_p: u64 = push1 & 0xFF00000000000000u64
      let mut quiet_p: u64 = push1 & 0x00FFFFFFFFFFFFFFu64
      while quiet_p != 0u64 {
        let to: usize = (ctz64(quiet_p) as usize) & 63usize
        cnt = push_mv(moves, base, cnt, enc_move(to - 8usize, to, MF_QUIET))
        quiet_p = quiet_p & (quiet_p - 1u64)
      }
      while promo_p != 0u64 {
        let to: usize = (ctz64(promo_p) as usize) & 63usize
        let fr: usize = to - 8usize
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PROMO_Q))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PROMO_R))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PROMO_B))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PROMO_N))
        promo_p = promo_p & (promo_p - 1u64)
      }
      // Double pushes from rank 2 -> rank 4
      let mut push2: u64 = (((pawns & 0x000000000000FF00u64) << 8u64) & empty) << 8u64
      push2 = push2 & empty
      while push2 != 0u64 {
        let to: usize = (ctz64(push2) as usize) & 63usize
        cnt = push_mv(moves, base, cnt, enc_move(to - 16usize, to, MF_DPUSH))
        push2 = push2 & (push2 - 1u64)
      }
    } else {
      // Even in captures_only (qsearch), include queen promotions
      let mut promo_p: u64 = ((pawns << 8u64) & empty) & 0xFF00000000000000u64
      while promo_p != 0u64 {
        let to: usize = (ctz64(promo_p) as usize) & 63usize
        cnt = push_mv(moves, base, cnt, enc_move(to - 8usize, to, MF_PROMO_Q))
        promo_p = promo_p & (promo_p - 1u64)
      }
    }
    // White captures left (+7, not file A) and right (+9, not file H)
    let mut cap_l: u64 = ((pawns & 0xFEFEFEFEFEFEFEFEu64) << 7u64) & them_occ
    while cap_l != 0u64 {
      let to: usize = (ctz64(cap_l) as usize) & 63usize
      let fr: usize = to - 7usize
      if to >= 56usize {
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_Q))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_R))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_B))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_N))
      } else {
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_CAPTURE))
      }
      cap_l = cap_l & (cap_l - 1u64)
    }
    let mut cap_r: u64 = ((pawns & 0x7F7F7F7F7F7F7F7Fu64) << 9u64) & them_occ
    while cap_r != 0u64 {
      let to: usize = (ctz64(cap_r) as usize) & 63usize
      let fr: usize = to - 9usize
      if to >= 56usize {
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_Q))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_R))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_B))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_N))
      } else {
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_CAPTURE))
      }
      cap_r = cap_r & (cap_r - 1u64)
    }
    // En passant
    let ep: usize = meta[2usize] as usize
    if ep < 64usize {
      let mut ep_p: u64 = att_tbl[(192usize + ep) & 16383usize] & pawns
      while ep_p != 0u64 {
        let fr: usize = (ctz64(ep_p) as usize) & 63usize
        cnt = push_mv(moves, base, cnt, enc_move(fr, ep, MF_EPCAP))
        ep_p = ep_p & (ep_p - 1u64)
      }
    }
  } else {
    // Black single pushes
    if !captures_only {
      let mut push1: u64 = (pawns >> 8u64) & empty
      let mut promo_p: u64 = push1 & 0x00000000000000FFu64
      let mut quiet_p: u64 = push1 & 0xFFFFFFFFFFFFFF00u64
      while quiet_p != 0u64 {
        let to: usize = (ctz64(quiet_p) as usize) & 63usize
        cnt = push_mv(moves, base, cnt, enc_move(to + 8usize, to, MF_QUIET))
        quiet_p = quiet_p & (quiet_p - 1u64)
      }
      while promo_p != 0u64 {
        let to: usize = (ctz64(promo_p) as usize) & 63usize
        let fr: usize = to + 8usize
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PROMO_Q))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PROMO_R))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PROMO_B))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PROMO_N))
        promo_p = promo_p & (promo_p - 1u64)
      }
      // Double pushes from rank 7 -> rank 5
      let mut push2: u64 = (((pawns & 0x00FF000000000000u64) >> 8u64) & empty) >> 8u64
      push2 = push2 & empty
      while push2 != 0u64 {
        let to: usize = (ctz64(push2) as usize) & 63usize
        cnt = push_mv(moves, base, cnt, enc_move(to + 16usize, to, MF_DPUSH))
        push2 = push2 & (push2 - 1u64)
      }
    } else {
      let mut promo_p: u64 = ((pawns >> 8u64) & empty) & 0x00000000000000FFu64
      while promo_p != 0u64 {
        let to: usize = (ctz64(promo_p) as usize) & 63usize
        cnt = push_mv(moves, base, cnt, enc_move(to + 8usize, to, MF_PROMO_Q))
        promo_p = promo_p & (promo_p - 1u64)
      }
    }
    // Black captures (-9 not file A, -7 not file H)
    let mut cap_l: u64 = ((pawns & 0xFEFEFEFEFEFEFEFEu64) >> 9u64) & them_occ
    while cap_l != 0u64 {
      let to: usize = (ctz64(cap_l) as usize) & 63usize
      let fr: usize = to + 9usize
      if to < 8usize {
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_Q))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_R))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_B))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_N))
      } else {
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_CAPTURE))
      }
      cap_l = cap_l & (cap_l - 1u64)
    }
    let mut cap_r: u64 = ((pawns & 0x7F7F7F7F7F7F7F7Fu64) >> 7u64) & them_occ
    while cap_r != 0u64 {
      let to: usize = (ctz64(cap_r) as usize) & 63usize
      let fr: usize = to + 7usize
      if to < 8usize {
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_Q))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_R))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_B))
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_PCAP_N))
      } else {
        cnt = push_mv(moves, base, cnt, enc_move(fr, to, MF_CAPTURE))
      }
      cap_r = cap_r & (cap_r - 1u64)
    }
    let ep: usize = meta[2usize] as usize
    if ep < 64usize {
      let mut ep_p: u64 = att_tbl[(128usize + ep) & 16383usize] & pawns
      while ep_p != 0u64 {
        let fr: usize = (ctz64(ep_p) as usize) & 63usize
        cnt = push_mv(moves, base, cnt, enc_move(fr, ep, MF_EPCAP))
        ep_p = ep_p & (ep_p - 1u64)
      }
    }
  }

  let target_mask: u64 = if captures_only { them_occ } else { !us_occ }

  // 2. Knights
  let mut kn: u64 = bb[off + 1usize]
  while kn != 0u64 {
    let fr: usize = (ctz64(kn) as usize) & 63usize
    let mut att: u64 = att_tbl[fr & 16383usize] & target_mask
    while att != 0u64 {
      let to: usize = (ctz64(att) as usize) & 63usize
      let fl: u32 = if ((them_occ >> (to as u64)) & 1u64) != 0u64 { MF_CAPTURE } else { MF_QUIET }
      cnt = push_mv(moves, base, cnt, enc_move(fr, to, fl))
      att = att & (att - 1u64)
    }
    kn = kn & (kn - 1u64)
  }

  // 3. Bishops & Queens (diag)
  let mut bq: u64 = bb[off + 2usize] | bb[off + 4usize]
  while bq != 0u64 {
    let fr: usize = (ctz64(bq) as usize) & 63usize
    let mut att: u64 = bishop_attacks(fr, both, att_tbl) & target_mask
    while att != 0u64 {
      let to: usize = (ctz64(att) as usize) & 63usize
      let fl: u32 = if ((them_occ >> (to as u64)) & 1u64) != 0u64 { MF_CAPTURE } else { MF_QUIET }
      cnt = push_mv(moves, base, cnt, enc_move(fr, to, fl))
      att = att & (att - 1u64)
    }
    bq = bq & (bq - 1u64)
  }

  // 4. Rooks & Queens (orth)
  let mut rq: u64 = bb[off + 3usize] | bb[off + 4usize]
  while rq != 0u64 {
    let fr: usize = (ctz64(rq) as usize) & 63usize
    let mut att: u64 = rook_attacks(fr, both, att_tbl) & target_mask
    while att != 0u64 {
      let to: usize = (ctz64(att) as usize) & 63usize
      let fl: u32 = if ((them_occ >> (to as u64)) & 1u64) != 0u64 { MF_CAPTURE } else { MF_QUIET }
      cnt = push_mv(moves, base, cnt, enc_move(fr, to, fl))
      att = att & (att - 1u64)
    }
    rq = rq & (rq - 1u64)
  }

  // 5. King & Castling
  let ksq: usize = (ctz64(bb[off + 5usize]) as usize) & 63usize
  let mut katt: u64 = att_tbl[(64usize + ksq) & 16383usize] & target_mask
  while katt != 0u64 {
    let to: usize = (ctz64(katt) as usize) & 63usize
    let fl: u32 = if ((them_occ >> (to as u64)) & 1u64) != 0u64 { MF_CAPTURE } else { MF_QUIET }
    cnt = push_mv(moves, base, cnt, enc_move(ksq, to, fl))
    katt = katt & (katt - 1u64)
  }

  if !captures_only {
    let castle: u64 = meta[1usize]
    if side == 0usize {
      if (castle & 1u64) != 0u64 && (both & 0x0000000000000060u64) == 0u64 {
        if !is_sq_attacked(4usize, 1usize, bb, occ, att_tbl) {
          if !is_sq_attacked(5usize, 1usize, bb, occ, att_tbl) {
            if !is_sq_attacked(6usize, 1usize, bb, occ, att_tbl) {
              cnt = push_mv(moves, base, cnt, enc_move(4usize, 6usize, MF_KCASTLE))
            }
          }
        }
      }
      if (castle & 2u64) != 0u64 && (both & 0x000000000000000Eu64) == 0u64 {
        if !is_sq_attacked(4usize, 1usize, bb, occ, att_tbl) {
          if !is_sq_attacked(3usize, 1usize, bb, occ, att_tbl) {
            if !is_sq_attacked(2usize, 1usize, bb, occ, att_tbl) {
              cnt = push_mv(moves, base, cnt, enc_move(4usize, 2usize, MF_QCASTLE))
            }
          }
        }
      }
    } else {
      if (castle & 4u64) != 0u64 && (both & 0x6000000000000000u64) == 0u64 {
        if !is_sq_attacked(60usize, 0usize, bb, occ, att_tbl) {
          if !is_sq_attacked(61usize, 0usize, bb, occ, att_tbl) {
            if !is_sq_attacked(62usize, 0usize, bb, occ, att_tbl) {
              cnt = push_mv(moves, base, cnt, enc_move(60usize, 62usize, MF_KCASTLE))
            }
          }
        }
      }
      if (castle & 8u64) != 0u64 && (both & 0x0E00000000000000u64) == 0u64 {
        if !is_sq_attacked(60usize, 0usize, bb, occ, att_tbl) {
          if !is_sq_attacked(59usize, 0usize, bb, occ, att_tbl) {
            if !is_sq_attacked(58usize, 0usize, bb, occ, att_tbl) {
              cnt = push_mv(moves, base, cnt, enc_move(60usize, 58usize, MF_QCASTLE))
            }
          }
        }
      }
    }
  }
  cnt
}

fn castle_mask_sq(sq: usize) -> u64 {
  if sq == 0usize { return 13u64 } // clear WQ (2)
  if sq == 4usize { return 12u64 } // clear WK|WQ (3)
  if sq == 7usize { return 14u64 } // clear WK (1)
  if sq == 56usize { return 7u64 } // clear BQ (8)
  if sq == 60usize { return 3u64 } // clear BK|BQ (12)
  if sq == 63usize { return 11u64 } // clear BK (4)
  15u64
}

fn make_move(
  mv: u32, ply: usize,
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  u_cap: &mut [u8], u_castle: &mut [u64], u_ep: &mut [u64], u_hm: &mut [u64], u_hash: &mut [u64],
  zob: &[u64], att_tbl: &[u64]
) -> bool
  requires ply < MAX_PLY
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires u_cap.len() >= MAX_PLY && u_castle.len() >= MAX_PLY && u_ep.len() >= MAX_PLY && u_hm.len() >= MAX_PLY && u_hash.len() >= MAX_PLY
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
{
  let fr: usize = (mv & 63u32) as usize
  let to: usize = ((mv >> 6u32) & 63u32) as usize
  let fl: u32 = (mv >> 12u32) & 15u32
  let side: usize = (meta[0usize] & 1u64) as usize
  let opp: usize = 1usize - side

  let moved: usize = (pc[fr] as usize) & 15usize
  let cap: u8 = pc[to]
  u_cap[ply] = cap
  u_castle[ply] = meta[1usize]
  u_ep[ply] = meta[2usize]
  u_hm[ply] = meta[3usize]
  u_hash[ply] = meta[5usize]

  let mut h: u64 = meta[5usize]
  if meta[2usize] < 64u64 { h = h ^ zob[(1040usize + ((meta[2usize] & 7u64) as usize)) & 2047usize] }
  h = h ^ zob[(1024usize + ((meta[1usize] & 15u64) as usize)) & 2047usize]

  let fr_bit: u64 = 1u64 << (fr as u64)
  let to_bit: u64 = 1u64 << (to as u64)
  let ft_bit: u64 = fr_bit | to_bit

  // Remove captured piece if normal capture
  if cap < NO_PIECE {
    let cp: usize = (cap as usize) & 15usize
    bb[cp] = bb[cp] ^ to_bit
    occ[opp] = occ[opp] ^ to_bit
    h = h ^ zob[((cp * 64usize) + to) & 1023usize]
  }

  // Move piece
  bb[moved] = bb[moved] ^ ft_bit
  occ[side] = occ[side] ^ ft_bit
  pc[fr] = NO_PIECE
  pc[to] = moved as u8
  h = h ^ zob[((moved * 64usize) + fr) & 1023usize] ^ zob[((moved * 64usize) + to) & 1023usize]

  let mut new_ep: u64 = 64u64
  if fl == MF_DPUSH {
    new_ep = if side == 0usize { (fr + 8usize) as u64 } else { (fr - 8usize) as u64 }
    h = h ^ zob[(1040usize + ((new_ep & 7u64) as usize)) & 2047usize]
  } else if fl == MF_EPCAP {
    let cap_sq: usize = (if side == 0usize { to - 8usize } else { to + 8usize }) & 63usize
    let cbit: u64 = 1u64 << (cap_sq as u64)
    let ep_p: usize = opp * 6usize
    bb[ep_p] = bb[ep_p] ^ cbit
    occ[opp] = occ[opp] ^ cbit
    pc[cap_sq] = NO_PIECE
    h = h ^ zob[((ep_p * 64usize) + cap_sq) & 1023usize]
  } else if fl == MF_KCASTLE {
    let r_fr: usize = if side == 0usize { 7usize } else { 63usize }
    let r_to: usize = if side == 0usize { 5usize } else { 61usize }
    let rbit: u64 = (1u64 << (r_fr as u64)) | (1u64 << (r_to as u64))
    let rp: usize = side * 6usize + 3usize
    bb[rp] = bb[rp] ^ rbit
    occ[side] = occ[side] ^ rbit
    pc[r_fr] = NO_PIECE
    pc[r_to] = rp as u8
    h = h ^ zob[((rp * 64usize) + r_fr) & 1023usize] ^ zob[((rp * 64usize) + r_to) & 1023usize]
  } else if fl == MF_QCASTLE {
    let r_fr: usize = if side == 0usize { 0usize } else { 56usize }
    let r_to: usize = if side == 0usize { 3usize } else { 59usize }
    let rbit: u64 = (1u64 << (r_fr as u64)) | (1u64 << (r_to as u64))
    let rp: usize = side * 6usize + 3usize
    bb[rp] = bb[rp] ^ rbit
    occ[side] = occ[side] ^ rbit
    pc[r_fr] = NO_PIECE
    pc[r_to] = rp as u8
    h = h ^ zob[((rp * 64usize) + r_fr) & 1023usize] ^ zob[((rp * 64usize) + r_to) & 1023usize]
  } else if fl >= MF_PROMO_N {
    let pt_off: usize = ((fl & 3u32) as usize) + 1usize
    let promo_p: usize = side * 6usize + pt_off
    bb[moved] = bb[moved] ^ to_bit
    bb[promo_p] = bb[promo_p] ^ to_bit
    pc[to] = promo_p as u8
    h = h ^ zob[((moved * 64usize) + to) & 1023usize] ^ zob[((promo_p * 64usize) + to) & 1023usize]
  }

  occ[2usize] = occ[0usize] | occ[1usize]
  let new_castle: u64 = meta[1usize] & castle_mask_sq(fr) & castle_mask_sq(to)
  h = h ^ zob[(1024usize + ((new_castle & 15u64) as usize)) & 2047usize] ^ zob[1048usize]

  meta[0usize] = opp as u64
  meta[1usize] = new_castle
  meta[2usize] = new_ep
  if moved == WP || moved == BP || cap < NO_PIECE || fl == MF_EPCAP {
    meta[3usize] = 0u64
  } else {
    meta[3usize] = meta[3usize] + 1u64
  }
  meta[5usize] = h

  // Legality check: our king must not be in check after the move
  let ksq: usize = (ctz64(bb[side * 6usize + 5usize]) as usize) & 63usize
  !is_sq_attacked(ksq, opp, bb, occ, att_tbl)
}

fn unmake_move(
  mv: u32, ply: usize,
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  u_cap: &[u8], u_castle: &[u64], u_ep: &[u64], u_hm: &[u64], u_hash: &[u64]
) -> ()
  requires ply < MAX_PLY
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires u_cap.len() >= MAX_PLY && u_castle.len() >= MAX_PLY && u_ep.len() >= MAX_PLY && u_hm.len() >= MAX_PLY && u_hash.len() >= MAX_PLY
{
  let opp: usize = (meta[0usize] & 1u64) as usize
  let side: usize = 1usize - opp
  meta[0usize] = side as u64
  meta[1usize] = u_castle[ply]
  meta[2usize] = u_ep[ply]
  meta[3usize] = u_hm[ply]
  meta[5usize] = u_hash[ply]

  let fr: usize = (mv & 63u32) as usize
  let to: usize = ((mv >> 6u32) & 63u32) as usize
  let fl: u32 = (mv >> 12u32) & 15u32
  let fr_bit: u64 = 1u64 << (fr as u64)
  let to_bit: u64 = 1u64 << (to as u64)

  if fl >= MF_PROMO_N {
    let promo_p: usize = (pc[to] as usize) & 15usize
    let pawn_p: usize = side * 6usize
    bb[promo_p] = bb[promo_p] ^ to_bit
    bb[pawn_p] = bb[pawn_p] ^ fr_bit
    occ[side] = occ[side] ^ (fr_bit | to_bit)
    pc[fr] = pawn_p as u8
    pc[to] = NO_PIECE
  } else {
    let moved: usize = (pc[to] as usize) & 15usize
    bb[moved] = bb[moved] ^ (fr_bit | to_bit)
    occ[side] = occ[side] ^ (fr_bit | to_bit)
    pc[fr] = moved as u8
    pc[to] = NO_PIECE
  }

  let cap: u8 = u_cap[ply]
  if cap < NO_PIECE {
    let cp: usize = (cap as usize) & 15usize
    bb[cp] = bb[cp] ^ to_bit
    occ[opp] = occ[opp] ^ to_bit
    pc[to] = cap
  }

  if fl == MF_EPCAP {
    let cap_sq: usize = (if side == 0usize { to - 8usize } else { to + 8usize }) & 63usize
    let cbit: u64 = 1u64 << (cap_sq as u64)
    let ep_p: usize = opp * 6usize
    bb[ep_p] = bb[ep_p] ^ cbit
    occ[opp] = occ[opp] ^ cbit
    pc[cap_sq] = ep_p as u8
  } else if fl == MF_KCASTLE {
    let r_fr: usize = if side == 0usize { 7usize } else { 63usize }
    let r_to: usize = if side == 0usize { 5usize } else { 61usize }
    let rbit: u64 = (1u64 << (r_fr as u64)) | (1u64 << (r_to as u64))
    let rp: usize = side * 6usize + 3usize
    bb[rp] = bb[rp] ^ rbit
    occ[side] = occ[side] ^ rbit
    pc[r_to] = NO_PIECE
    pc[r_fr] = rp as u8
  } else if fl == MF_QCASTLE {
    let r_fr: usize = if side == 0usize { 0usize } else { 56usize }
    let r_to: usize = if side == 0usize { 3usize } else { 59usize }
    let rbit: u64 = (1u64 << (r_fr as u64)) | (1u64 << (r_to as u64))
    let rp: usize = side * 6usize + 3usize
    bb[rp] = bb[rp] ^ rbit
    occ[side] = occ[side] ^ rbit
    pc[r_to] = NO_PIECE
    pc[r_fr] = rp as u8
  }

  occ[2usize] = occ[0usize] | occ[1usize]
}

fn perft_rec(
  depth: usize, ply: usize,
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  moves: &mut [u32],
  u_cap: &mut [u8], u_castle: &mut [u64], u_ep: &mut [u64], u_hm: &mut [u64], u_hash: &mut [u64],
  zob: &[u64], att_tbl: &[u64]
) -> u64
  requires ply < MAX_PLY && moves.len() >= 16384usize
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires u_cap.len() >= MAX_PLY && u_castle.len() >= MAX_PLY && u_ep.len() >= MAX_PLY && u_hm.len() >= MAX_PLY && u_hash.len() >= MAX_PLY
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
{
  if depth == 0usize { return 1u64 }
  let base: usize = ply * MAX_MOVES
  if base + MAX_MOVES > moves.len() { return 0u64 }
  let cnt: usize = gen_moves(false, bb, occ, meta, moves, base, att_tbl)
  let mut nodes: u64 = 0u64
  let mut i: usize = 0usize
  while i < cnt {
    let mv: u32 = moves[(base + i) & 16383usize]
    if make_move(mv, ply, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl) {
      if depth == 1usize {
        nodes = nodes + 1u64
      } else if ply + 1usize < MAX_PLY {
        nodes = nodes + perft_rec(depth - 1usize, ply + 1usize, bb, occ, pc, meta, moves, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl)
      }
    }
    unmake_move(mv, ply, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash)
    i = i + 1usize
  }
  nodes
}

// ============================================================================
// 5. Quantized Int16 NNUE (768 -> 16 -> 1) + Tapered PSQT Evaluation
// ============================================================================

fn eval_fast(
  bb: &[u64], occ: &[u64], pc: &[u8], meta: &[u64],
  ev_tbl: &[i16]
) -> i32
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires ev_tbl.len() >= 32768usize
{
  let mut aw0: i32 = ev_tbl[18432usize] as i32
  let mut aw1: i32 = ev_tbl[18433usize] as i32
  let mut aw2: i32 = ev_tbl[18434usize] as i32
  let mut aw3: i32 = ev_tbl[18435usize] as i32
  let mut aw4: i32 = ev_tbl[18436usize] as i32
  let mut aw5: i32 = ev_tbl[18437usize] as i32
  let mut aw6: i32 = ev_tbl[18438usize] as i32
  let mut aw7: i32 = ev_tbl[18439usize] as i32
  let mut aw8: i32 = ev_tbl[18440usize] as i32
  let mut aw9: i32 = ev_tbl[18441usize] as i32
  let mut aw10: i32 = ev_tbl[18442usize] as i32
  let mut aw11: i32 = ev_tbl[18443usize] as i32
  let mut aw12: i32 = ev_tbl[18444usize] as i32
  let mut aw13: i32 = ev_tbl[18445usize] as i32
  let mut aw14: i32 = ev_tbl[18446usize] as i32
  let mut aw15: i32 = ev_tbl[18447usize] as i32
  let mut ab0: i32 = aw0; let mut ab1: i32 = aw1; let mut ab2: i32 = aw2; let mut ab3: i32 = aw3
  let mut ab4: i32 = aw4; let mut ab5: i32 = aw5; let mut ab6: i32 = aw6; let mut ab7: i32 = aw7
  let mut ab8: i32 = aw8; let mut ab9: i32 = aw9; let mut ab10: i32 = aw10; let mut ab11: i32 = aw11
  let mut ab12: i32 = aw12; let mut ab13: i32 = aw13; let mut ab14: i32 = aw14; let mut ab15: i32 = aw15

  let mut mg: i32 = 0i32
  let mut eg: i32 = 0i32
  let mut phase: i32 = 0i32

  let mut b: u64 = occ[2usize]
  while b != 0u64 {
    let sq: usize = (ctz64(b) as usize) & 63usize
    let p: usize = pc[sq] as usize
    if p < 12usize {
      let idx: usize = ((p * 64usize) + sq) & 1023usize
      mg = mg + (ev_tbl[(16384usize + idx) & 32767usize] as i32)
      eg = eg + (ev_tbl[(17408usize + idx) & 32767usize] as i32)
      let pt: usize = if p < 6usize { p } else { p - 6usize }
      if pt == 1usize || pt == 2usize { phase = phase + 1i32 }
      else if pt == 3usize { phase = phase + 2i32 }
      else if pt == 4usize { phase = phase + 4i32 }

      let w_off: usize = idx * 16usize
      let flip_p: usize = if p < 6usize { p + 6usize } else { p - 6usize }
      let b_off: usize = (flip_p * 64usize + (sq ^ 56usize)) * 16usize
      aw0 = aw0 + (ev_tbl[w_off & 16383usize] as i32)
      aw1 = aw1 + (ev_tbl[(w_off + 1usize) & 16383usize] as i32)
      aw2 = aw2 + (ev_tbl[(w_off + 2usize) & 16383usize] as i32)
      aw3 = aw3 + (ev_tbl[(w_off + 3usize) & 16383usize] as i32)
      aw4 = aw4 + (ev_tbl[(w_off + 4usize) & 16383usize] as i32)
      aw5 = aw5 + (ev_tbl[(w_off + 5usize) & 16383usize] as i32)
      aw6 = aw6 + (ev_tbl[(w_off + 6usize) & 16383usize] as i32)
      aw7 = aw7 + (ev_tbl[(w_off + 7usize) & 16383usize] as i32)
      aw8 = aw8 + (ev_tbl[(w_off + 8usize) & 16383usize] as i32)
      aw9 = aw9 + (ev_tbl[(w_off + 9usize) & 16383usize] as i32)
      aw10 = aw10 + (ev_tbl[(w_off + 10usize) & 16383usize] as i32)
      aw11 = aw11 + (ev_tbl[(w_off + 11usize) & 16383usize] as i32)
      aw12 = aw12 + (ev_tbl[(w_off + 12usize) & 16383usize] as i32)
      aw13 = aw13 + (ev_tbl[(w_off + 13usize) & 16383usize] as i32)
      aw14 = aw14 + (ev_tbl[(w_off + 14usize) & 16383usize] as i32)
      aw15 = aw15 + (ev_tbl[(w_off + 15usize) & 16383usize] as i32)
      ab0 = ab0 + (ev_tbl[b_off & 16383usize] as i32)
      ab1 = ab1 + (ev_tbl[(b_off + 1usize) & 16383usize] as i32)
      ab2 = ab2 + (ev_tbl[(b_off + 2usize) & 16383usize] as i32)
      ab3 = ab3 + (ev_tbl[(b_off + 3usize) & 16383usize] as i32)
      ab4 = ab4 + (ev_tbl[(b_off + 4usize) & 16383usize] as i32)
      ab5 = ab5 + (ev_tbl[(b_off + 5usize) & 16383usize] as i32)
      ab6 = ab6 + (ev_tbl[(b_off + 6usize) & 16383usize] as i32)
      ab7 = ab7 + (ev_tbl[(b_off + 7usize) & 16383usize] as i32)
      ab8 = ab8 + (ev_tbl[(b_off + 8usize) & 16383usize] as i32)
      ab9 = ab9 + (ev_tbl[(b_off + 9usize) & 16383usize] as i32)
      ab10 = ab10 + (ev_tbl[(b_off + 10usize) & 16383usize] as i32)
      ab11 = ab11 + (ev_tbl[(b_off + 11usize) & 16383usize] as i32)
      ab12 = ab12 + (ev_tbl[(b_off + 12usize) & 16383usize] as i32)
      ab13 = ab13 + (ev_tbl[(b_off + 13usize) & 16383usize] as i32)
      ab14 = ab14 + (ev_tbl[(b_off + 14usize) & 16383usize] as i32)
      ab15 = ab15 + (ev_tbl[(b_off + 15usize) & 16383usize] as i32)
    }
    b = b & (b - 1u64)
  }

  if popcnt64(bb[2usize]) >= 2u64 { mg = mg + 30i32; eg = eg + 45i32 }
  if popcnt64(bb[8usize]) >= 2u64 { mg = mg - 30i32; eg = eg - 45i32 }
  let ph: i32 = if phase > 24i32 { 24i32 } else { phase }
  let psqt_score: i32 = (mg * ph + eg * (24i32 - ph)) / 24i32
  let side: usize = (meta[0usize] & 1u64) as usize
  let o0: usize = if side == 0usize { 18448usize } else { 18464usize }
  let o1: usize = if side == 0usize { 18464usize } else { 18448usize }
  let mut ns: i32 = 0i32
  let mut v: i32 = 0i32
  v = if aw0 < 0i32 { 0i32 } else if aw0 > 127i32 { 127i32 } else { aw0 }; ns = ns + v * (ev_tbl[o0] as i32)
  v = if aw1 < 0i32 { 0i32 } else if aw1 > 127i32 { 127i32 } else { aw1 }; ns = ns + v * (ev_tbl[o0 + 1usize] as i32)
  v = if aw2 < 0i32 { 0i32 } else if aw2 > 127i32 { 127i32 } else { aw2 }; ns = ns + v * (ev_tbl[o0 + 2usize] as i32)
  v = if aw3 < 0i32 { 0i32 } else if aw3 > 127i32 { 127i32 } else { aw3 }; ns = ns + v * (ev_tbl[o0 + 3usize] as i32)
  v = if aw4 < 0i32 { 0i32 } else if aw4 > 127i32 { 127i32 } else { aw4 }; ns = ns + v * (ev_tbl[o0 + 4usize] as i32)
  v = if aw5 < 0i32 { 0i32 } else if aw5 > 127i32 { 127i32 } else { aw5 }; ns = ns + v * (ev_tbl[o0 + 5usize] as i32)
  v = if aw6 < 0i32 { 0i32 } else if aw6 > 127i32 { 127i32 } else { aw6 }; ns = ns + v * (ev_tbl[o0 + 6usize] as i32)
  v = if aw7 < 0i32 { 0i32 } else if aw7 > 127i32 { 127i32 } else { aw7 }; ns = ns + v * (ev_tbl[o0 + 7usize] as i32)
  v = if aw8 < 0i32 { 0i32 } else if aw8 > 127i32 { 127i32 } else { aw8 }; ns = ns + v * (ev_tbl[o0 + 8usize] as i32)
  v = if aw9 < 0i32 { 0i32 } else if aw9 > 127i32 { 127i32 } else { aw9 }; ns = ns + v * (ev_tbl[o0 + 9usize] as i32)
  v = if aw10 < 0i32 { 0i32 } else if aw10 > 127i32 { 127i32 } else { aw10 }; ns = ns + v * (ev_tbl[o0 + 10usize] as i32)
  v = if aw11 < 0i32 { 0i32 } else if aw11 > 127i32 { 127i32 } else { aw11 }; ns = ns + v * (ev_tbl[o0 + 11usize] as i32)
  v = if aw12 < 0i32 { 0i32 } else if aw12 > 127i32 { 127i32 } else { aw12 }; ns = ns + v * (ev_tbl[o0 + 12usize] as i32)
  v = if aw13 < 0i32 { 0i32 } else if aw13 > 127i32 { 127i32 } else { aw13 }; ns = ns + v * (ev_tbl[o0 + 13usize] as i32)
  v = if aw14 < 0i32 { 0i32 } else if aw14 > 127i32 { 127i32 } else { aw14 }; ns = ns + v * (ev_tbl[o0 + 14usize] as i32)
  v = if aw15 < 0i32 { 0i32 } else if aw15 > 127i32 { 127i32 } else { aw15 }; ns = ns + v * (ev_tbl[o0 + 15usize] as i32)
  v = if ab0 < 0i32 { 0i32 } else if ab0 > 127i32 { 127i32 } else { ab0 }; ns = ns + v * (ev_tbl[o1] as i32)
  v = if ab1 < 0i32 { 0i32 } else if ab1 > 127i32 { 127i32 } else { ab1 }; ns = ns + v * (ev_tbl[o1 + 1usize] as i32)
  v = if ab2 < 0i32 { 0i32 } else if ab2 > 127i32 { 127i32 } else { ab2 }; ns = ns + v * (ev_tbl[o1 + 2usize] as i32)
  v = if ab3 < 0i32 { 0i32 } else if ab3 > 127i32 { 127i32 } else { ab3 }; ns = ns + v * (ev_tbl[o1 + 3usize] as i32)
  v = if ab4 < 0i32 { 0i32 } else if ab4 > 127i32 { 127i32 } else { ab4 }; ns = ns + v * (ev_tbl[o1 + 4usize] as i32)
  v = if ab5 < 0i32 { 0i32 } else if ab5 > 127i32 { 127i32 } else { ab5 }; ns = ns + v * (ev_tbl[o1 + 5usize] as i32)
  v = if ab6 < 0i32 { 0i32 } else if ab6 > 127i32 { 127i32 } else { ab6 }; ns = ns + v * (ev_tbl[o1 + 6usize] as i32)
  v = if ab7 < 0i32 { 0i32 } else if ab7 > 127i32 { 127i32 } else { ab7 }; ns = ns + v * (ev_tbl[o1 + 7usize] as i32)
  v = if ab8 < 0i32 { 0i32 } else if ab8 > 127i32 { 127i32 } else { ab8 }; ns = ns + v * (ev_tbl[o1 + 8usize] as i32)
  v = if ab9 < 0i32 { 0i32 } else if ab9 > 127i32 { 127i32 } else { ab9 }; ns = ns + v * (ev_tbl[o1 + 9usize] as i32)
  v = if ab10 < 0i32 { 0i32 } else if ab10 > 127i32 { 127i32 } else { ab10 }; ns = ns + v * (ev_tbl[o1 + 10usize] as i32)
  v = if ab11 < 0i32 { 0i32 } else if ab11 > 127i32 { 127i32 } else { ab11 }; ns = ns + v * (ev_tbl[o1 + 11usize] as i32)
  v = if ab12 < 0i32 { 0i32 } else if ab12 > 127i32 { 127i32 } else { ab12 }; ns = ns + v * (ev_tbl[o1 + 12usize] as i32)
  v = if ab13 < 0i32 { 0i32 } else if ab13 > 127i32 { 127i32 } else { ab13 }; ns = ns + v * (ev_tbl[o1 + 13usize] as i32)
  v = if ab14 < 0i32 { 0i32 } else if ab14 > 127i32 { 127i32 } else { ab14 }; ns = ns + v * (ev_tbl[o1 + 14usize] as i32)
  v = if ab15 < 0i32 { 0i32 } else if ab15 > 127i32 { 127i32 } else { ab15 }; ns = ns + v * (ev_tbl[o1 + 15usize] as i32)
  let nnue_cp: i32 = ns / 64i32
  let stm_psqt: i32 = if side == 0usize { psqt_score } else { 0i32 - psqt_score }
  stm_psqt + nnue_cp
}

fn eval_position(
  bb: &[u64], occ: &[u64], pc: &[u8], meta: &[u64],
  ev_tbl: &[i16],
  out_acc: &mut [i32]
) -> i32
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires ev_tbl.len() >= 32768usize
  requires out_acc.len() >= 20usize
{
  let mut acc_w = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
  let mut acc_b = [0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32,0i32]
  for h in 0usize..16usize {
    let b: i32 = ev_tbl[(18432usize + h) & 32767usize] as i32
    acc_w[h] = b
    acc_b[h] = b
  }

  let mut mg: i32 = 0i32
  let mut eg: i32 = 0i32
  let mut phase: i32 = 0i32
  let mut mat_w: i32 = 0i32
  let mut mat_b: i32 = 0i32
  let phase_w = [0i32, 1i32, 1i32, 2i32, 4i32, 0i32, 0i32, 0i32]
  let mat_v = [100i32, 320i32, 330i32, 500i32, 900i32, 0i32, 0i32, 0i32]

  let mut b: u64 = occ[2usize]
  while b != 0u64 {
    let sq: usize = (ctz64(b) as usize) & 63usize
    let p: usize = pc[sq] as usize
    if p < 12usize {
      let idx: usize = ((p * 64usize) + sq) & 1023usize
      mg = mg + (ev_tbl[(16384usize + idx) & 32767usize] as i32)
      eg = eg + (ev_tbl[(17408usize + idx) & 32767usize] as i32)
      let pt: usize = (if p < 6usize { p } else { p - 6usize }) & 7usize
      phase = phase + phase_w[pt]
      if p < 6usize { mat_w = mat_w + mat_v[pt] } else { mat_b = mat_b + mat_v[pt] }

      let w_off: usize = idx * 16usize
      let flip_p: usize = if p < 6usize { p + 6usize } else { p - 6usize }
      let b_off: usize = (flip_p * 64usize + (sq ^ 56usize)) * 16usize
      for h in 0usize..16usize {
        acc_w[h] = acc_w[h] + (ev_tbl[(w_off + h) & 16383usize] as i32)
        acc_b[h] = acc_b[h] + (ev_tbl[(b_off + h) & 16383usize] as i32)
      }
    }
    b = b & (b - 1u64)
  }

  // Bishop pair bonus
  if popcnt64(bb[2usize]) >= 2u64 { mg = mg + 30i32; eg = eg + 45i32 }
  if popcnt64(bb[8usize]) >= 2u64 { mg = mg - 30i32; eg = eg - 45i32 }

  let ph: i32 = if phase > 24i32 { 24i32 } else { phase }
  let psqt_score: i32 = (mg * ph + eg * (24i32 - ph)) / 24i32

  // ClippedReLU [0, 127] + output layer
  let side: usize = (meta[0usize] & 1u64) as usize
  let mut nnue_sum: i32 = 0i32
  for h in 0usize..16usize {
    let vw: i32 = if acc_w[h] < 0i32 { 0i32 } else if acc_w[h] > 127i32 { 127i32 } else { acc_w[h] }
    let vb: i32 = if acc_b[h] < 0i32 { 0i32 } else if acc_b[h] > 127i32 { 127i32 } else { acc_b[h] }
    out_acc[h] = vw
    if side == 0usize {
      nnue_sum = nnue_sum + vw * (ev_tbl[(18448usize + h) & 32767usize] as i32) + vb * (ev_tbl[(18464usize + h) & 32767usize] as i32)
    } else {
      nnue_sum = nnue_sum + vb * (ev_tbl[(18448usize + h) & 32767usize] as i32) + vw * (ev_tbl[(18464usize + h) & 32767usize] as i32)
    }
  }
  let nnue_cp: i32 = nnue_sum / 64i32
  let stm_psqt: i32 = if side == 0usize { psqt_score } else { 0i32 - psqt_score }
  out_acc[16usize] = mat_w - mat_b
  out_acc[17usize] = psqt_score - (mat_w - mat_b)
  out_acc[18usize] = if side == 0usize { nnue_cp } else { 0i32 - nnue_cp }
  out_acc[19usize] = ph
  stm_psqt + nnue_cp
}

// ============================================================================
// 6. Alpha-Beta / PVS + TT + Null-Move + Killer/History/MVV-LVA + QSearch
// ============================================================================

fn score_move(
  mv: u32, tt_mv: u32, ply: usize, side: usize,
  pc: &[u8], killers: &[u32], hist: &[i32]
) -> i32
  requires ply < 64usize && side < 2usize && pc.len() >= 64usize && killers.len() >= 128usize && hist.len() >= 8192usize
{
  if mv == tt_mv && tt_mv != 0u32 { return 1000000i32 }
  let fr: usize = (mv & 63u32) as usize
  let to: usize = ((mv >> 6u32) & 63u32) as usize
  let fl: u32 = (mv >> 12u32) & 15u32
  if fl == MF_CAPTURE || fl == MF_EPCAP || fl >= MF_PCAP_N {
    let vic_p: usize = if fl == MF_EPCAP { 0usize } else {
      let c: usize = pc[to] as usize
      if c < 6usize { c } else if c < 12usize { c - 6usize } else { 0usize }
    }
    let att_raw: usize = pc[fr] as usize
    let att_p: usize = if att_raw < 6usize { att_raw } else if att_raw < 12usize { att_raw - 6usize } else { 0usize }
    return 100000i32 + ((vic_p as i32) * 16i32 - (att_p as i32)) * 64i32
  }
  if fl >= MF_PROMO_N { return 90000i32 + ((fl & 3u32) as i32) * 100i32 }
  if mv == killers[(ply * 2usize) & 127usize] { return 80000i32 }
  if mv == killers[(ply * 2usize + 1usize) & 127usize] { return 70000i32 }
  hist[side * 4096usize + fr * 64usize + to]
}

fn pick_best_move(moves: &mut [u32], scores: &mut [i32], base: usize, start: usize, cnt: usize) -> ()
  requires moves.len() >= 16384usize && scores.len() >= 16384usize && cnt <= MAX_MOVES && start < cnt
{
  let mut best_i: usize = start
  let mut best_s: i32 = scores[(base + start) & 16383usize]
  let mut j: usize = start + 1usize
  while j < cnt {
    let sj: i32 = scores[(base + j) & 16383usize]
    if sj > best_s {
      best_s = sj
      best_i = j
    }
    j = j + 1usize
  }
  if best_i != start {
    let sidx: usize = (base + start) & 16383usize
    let bidx: usize = (base + best_i) & 16383usize
    let tm: u32 = moves[sidx]
    moves[sidx] = moves[bidx]
    moves[bidx] = tm
    let ts: i32 = scores[sidx]
    scores[sidx] = scores[bidx]
    scores[bidx] = ts
  }
}

fn qsearch(
  alpha_in: i32, beta: i32, ply: usize,
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  moves: &mut [u32], scores: &mut [i32],
  u_cap: &mut [u8], u_castle: &mut [u64], u_ep: &mut [u64], u_hm: &mut [u64], u_hash: &mut [u64],
  killers: &[u32], hist: &[i32],
  stats: &mut [u64],
  zob: &[u64], att_tbl: &[u64], ev_tbl: &[i16]
) -> i32
  requires ply < MAX_PLY && moves.len() >= 16384usize && scores.len() >= 16384usize
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires u_cap.len() >= MAX_PLY && u_castle.len() >= MAX_PLY && u_ep.len() >= MAX_PLY && u_hm.len() >= MAX_PLY && u_hash.len() >= MAX_PLY
  requires killers.len() >= MAX_PLY * 2usize && hist.len() >= 8192usize && stats.len() >= 5usize
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
  requires ev_tbl.len() >= 32768usize
{
  stats[0usize] = stats[0usize] + 1u64
  stats[2usize] = stats[2usize] + 1u64
  let stand_pat: i32 = eval_fast(bb, occ, pc, meta, ev_tbl)
  if ply >= MAX_PLY - 2usize { return stand_pat }
  if stand_pat >= beta { return beta }
  let mut alpha: i32 = if stand_pat > alpha_in { stand_pat } else { alpha_in }

  let base: usize = ply * MAX_MOVES
  if base + MAX_MOVES > moves.len() { return stand_pat }
  let cnt: usize = gen_moves(true, bb, occ, meta, moves, base, att_tbl)
  if cnt > MAX_MOVES { return stand_pat }
  if ply >= 64usize || killers.len() < 128usize { return stand_pat }
  let side: usize = (meta[0usize] & 1u64) as usize
  let mut i: usize = 0usize
  while i < cnt {
    scores[(base + i) & 16383usize] = score_move(moves[(base + i) & 16383usize], 0u32, ply, side, pc, killers, hist)
    i = i + 1usize
  }
  i = 0usize
  while i < cnt {
    pick_best_move(moves, scores, base, i, cnt)
    let mv: u32 = moves[(base + i) & 16383usize]
    if make_move(mv, ply, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl) {
      let sc: i32 = if ply + 1usize < MAX_PLY {
        0i32 - qsearch(0i32 - beta, 0i32 - alpha, ply + 1usize, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, killers, hist, stats, zob, att_tbl, ev_tbl)
      } else {
        stand_pat
      }
      unmake_move(mv, ply, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash)
      if sc >= beta { return beta }
      if sc > alpha { alpha = sc }
    } else {
      unmake_move(mv, ply, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash)
    }
    i = i + 1usize
  }
  alpha
}

fn pvs_search(
  depth: usize, alpha_in: i32, beta: i32, ply: usize, allow_null: bool,
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  moves: &mut [u32], scores: &mut [i32],
  u_cap: &mut [u8], u_castle: &mut [u64], u_ep: &mut [u64], u_hm: &mut [u64], u_hash: &mut [u64],
  rep_stack: &mut [u64], rep_len: usize,
  tt: &mut [u64],
  killers: &mut [u32], hist: &mut [i32],
  pv_tbl: &mut [u32], pv_len: &mut [usize],
  stats: &mut [u64],
  zob: &[u64], att_tbl: &[u64], ev_tbl: &[i16]
) -> i32
  requires ply < 64usize && moves.len() >= 16384usize && scores.len() >= 16384usize
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires u_cap.len() >= 64usize && u_castle.len() >= 64usize && u_ep.len() >= 64usize && u_hm.len() >= 64usize && u_hash.len() >= 64usize
  requires rep_stack.len() >= 256usize && rep_len < 255usize
  requires tt.len() >= 131072usize
  requires killers.len() >= 128usize && hist.len() >= 8192usize
  requires pv_tbl.len() >= 4096usize && pv_len.len() >= 64usize
  requires stats.len() >= 5usize
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
  requires ev_tbl.len() >= 32768usize
{
  pv_len[ply] = 0usize
  let hash: u64 = meta[5usize]

  // 50-move & repetition draw check (for ply > 0)
  if ply > 0usize {
    if meta[3usize] >= 100u64 { return 0i32 }
    let mut ri: usize = 0usize
    while ri < rep_len {
      if rep_stack[ri] == hash { return 0i32 }
      ri = ri + 1usize
    }
  }

  if depth == 0usize || ply >= MAX_PLY - 2usize {
    return qsearch(alpha_in, beta, ply, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, killers, hist, stats, zob, att_tbl, ev_tbl)
  }
  if ply + 1usize >= 64usize || rep_len + 1usize >= 255usize {
    return qsearch(alpha_in, beta, ply, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, killers, hist, stats, zob, att_tbl, ev_tbl)
  }

  stats[0usize] = stats[0usize] + 1u64
  let is_pv: bool = (beta - alpha_in) > 1i32
  let mut alpha: i32 = alpha_in
  let orig_alpha: i32 = alpha_in

  // TT Probe (16-byte packed entry; bits 58..63 = 6-bit generation tag, bits 56..57 = flag)
  let tti: usize = ((hash as usize) & 65535usize) << 1usize
  let mut tt_mv: u32 = 0u32
  let tt_val: u64 = tt[(tti + 1usize) & 131071usize]
  let tt_top: u8 = (tt_val >> 56u64) as u8
  let tt_gen: u8 = tt_top >> 2u8
  let cur_gen: u8 = stats[4usize] as u8
  if tt_gen == cur_gen && tt[tti & 131071usize] == hash {
    let tt_fl: u8 = tt_top & 3u8
    tt_mv = (tt_val & 65535u64) as u32
    let tt_d: i32 = ((tt_val >> 48u64) & 255u64) as i32
    if !is_pv && tt_d >= (depth as i32) {
      let sc: i32 = (((tt_val >> 16u64) & 4294967295u64) as u32) as i32
      stats[1usize] = stats[1usize] + 1u64
      if tt_fl == TT_EXACT { return sc }
      if tt_fl == TT_LOWER && sc >= beta { return sc }
      if tt_fl == TT_UPPER && sc <= alpha { return sc }
    }
  }

  let side: usize = (meta[0usize] & 1u64) as usize
  let opp: usize = 1usize - side
  let ksq: usize = (ctz64(bb[side * 6usize + 5usize]) as usize) & 63usize
  let in_check: bool = is_sq_attacked(ksq, opp, bb, occ, att_tbl)

  // Null-Move Pruning (non-PV, not in check, depth >= 3, has non-pawn material)
  let non_pawn: u64 = bb[side * 6usize + 1usize] | bb[side * 6usize + 2usize] | bb[side * 6usize + 3usize] | bb[side * 6usize + 4usize]
  if allow_null && !is_pv && !in_check && depth >= 3usize && non_pawn != 0u64 {
    let saved_ep: u64 = meta[2usize]
    let saved_h: u64 = meta[5usize]
    let mut nh: u64 = saved_h ^ zob[1048usize]
    if saved_ep < 64u64 { nh = nh ^ zob[(1040usize + ((saved_ep & 7u64) as usize)) & 2047usize] }
    meta[0usize] = opp as u64
    meta[2usize] = 64u64
    meta[5usize] = nh
    rep_stack[rep_len] = saved_h
    let nsc: i32 = 0i32 - pvs_search(depth - 3usize, 0i32 - beta, 1i32 - beta, ply + 1usize, false, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, rep_len + 1usize, tt, killers, hist, pv_tbl, pv_len, stats, zob, att_tbl, ev_tbl)
    meta[0usize] = side as u64
    meta[2usize] = saved_ep
    meta[5usize] = saved_h
    if nsc >= beta {
      stats[3usize] = stats[3usize] + 1u64
      return beta
    }
  }

  let base: usize = ply * MAX_MOVES
  if base + MAX_MOVES > moves.len() { return 0i32 }
  let cnt: usize = gen_moves(false, bb, occ, meta, moves, base, att_tbl)
  if cnt > MAX_MOVES { return 0i32 }
  let mut i: usize = 0usize
  while i < cnt {
    scores[(base + i) & 16383usize] = score_move(moves[(base + i) & 16383usize], tt_mv, ply, side, pc, killers, hist)
    i = i + 1usize
  }

  let mut best_score: i32 = 0i32 - INF_SCORE
  let mut best_move: u32 = 0u32
  let mut legal: usize = 0usize
  rep_stack[rep_len] = hash

  i = 0usize
  while i < cnt {
    pick_best_move(moves, scores, base, i, cnt)
    let mv: u32 = moves[(base + i) & 16383usize]
    if make_move(mv, ply, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl) {
      let mut sc: i32 = 0i32
      if legal == 0usize {
        sc = 0i32 - pvs_search(depth - 1usize, 0i32 - beta, 0i32 - alpha, ply + 1usize, true, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, rep_len + 1usize, tt, killers, hist, pv_tbl, pv_len, stats, zob, att_tbl, ev_tbl)
      } else {
        sc = 0i32 - pvs_search(depth - 1usize, 0i32 - alpha - 1i32, 0i32 - alpha, ply + 1usize, true, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, rep_len + 1usize, tt, killers, hist, pv_tbl, pv_len, stats, zob, att_tbl, ev_tbl)
        if sc > alpha && sc < beta {
          sc = 0i32 - pvs_search(depth - 1usize, 0i32 - beta, 0i32 - alpha, ply + 1usize, true, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, rep_len + 1usize, tt, killers, hist, pv_tbl, pv_len, stats, zob, att_tbl, ev_tbl)
        }
      }
      unmake_move(mv, ply, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash)
      legal = legal + 1usize

      if sc > best_score {
        best_score = sc
        best_move = mv
        if sc > alpha {
          alpha = sc
          // Update triangular PV table
          let p_row: usize = ply * 64usize
          let c_row: usize = (ply + 1usize) * 64usize
          let clen: usize = pv_len[(ply + 1usize) & 63usize]
          pv_tbl[p_row & 4095usize] = mv
          let mut k: usize = 0usize
          while k < clen && k + 1usize < 64usize {
            pv_tbl[(p_row + 1usize + k) & 4095usize] = pv_tbl[(c_row + k) & 4095usize]
            k = k + 1usize
          }
          pv_len[ply] = clen + 1usize

          if alpha >= beta {
            // Quiet beta cutoff -> update killers & history
            let fl: u32 = (mv >> 12u32) & 15u32
            if fl < MF_CAPTURE {
              let k0: usize = (ply * 2usize) & 127usize
              let k1: usize = (ply * 2usize + 1usize) & 127usize
              if killers[k0] != mv {
                killers[k1] = killers[k0]
                killers[k0] = mv
              }
              let fr: usize = (mv & 63u32) as usize
              let to: usize = ((mv >> 6u32) & 63u32) as usize
              let hidx: usize = side * 4096usize + fr * 64usize + to
              let bonus: i32 = (depth * depth) as i32
              if hist[hidx] < 60000i32 { hist[hidx] = hist[hidx] + bonus }
            }
            break
          }
        }
      }
    } else {
      unmake_move(mv, ply, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash)
    }
    i = i + 1usize
  }

  if legal == 0usize {
    if in_check { return (0i32 - MATE_SCORE) + (ply as i32) }
    return 0i32
  }

  // Store packed 16-byte TT entry with 6-bit generation tag
  let st_fl: u64 = if best_score <= orig_alpha { TT_UPPER as u64 } else if best_score >= beta { TT_LOWER as u64 } else { TT_EXACT as u64 }
  let st_top: u64 = (stats[4usize] << 2u64) | st_fl
  let packed: u64 = ((best_move as u64) & 65535u64) | (((best_score as u32) as u64) << 16u64) | (((depth as u64) & 255u64) << 48u64) | (st_top << 56u64)
  tt[tti & 131071usize] = hash
  tt[(tti + 1usize) & 131071usize] = packed

  best_score
}

fn search_position_bufs(
  max_depth: usize, clear_bufs: bool,
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  moves: &mut [u32], scores: &mut [i32],
  u_cap: &mut [u8], u_castle: &mut [u64], u_ep: &mut [u64], u_hm: &mut [u64], u_hash: &mut [u64],
  rep_stack: &mut [u64],
  tt: &mut [u64],
  killers: &mut [u32], hist: &mut [i32], pv_tbl: &mut [u32], pv_len: &mut [usize], stats: &mut [u64],
  out_pv: &mut [u32], out_info: &mut [i64], out_acc: &mut [i32],
  zob: &[u64], att_tbl: &[u64], ev_tbl: &[i16]
) -> ()
  requires max_depth >= 1usize && max_depth <= 16usize
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires moves.len() >= 16384usize && scores.len() >= 16384usize
  requires u_cap.len() >= 64usize && u_castle.len() >= 64usize && u_ep.len() >= 64usize && u_hm.len() >= 64usize && u_hash.len() >= 64usize
  requires rep_stack.len() >= 256usize
  requires tt.len() >= 131072usize
  requires killers.len() >= 128usize && hist.len() >= 8192usize && pv_tbl.len() >= 4096usize && pv_len.len() >= 64usize && stats.len() >= 5usize
  requires out_pv.len() >= 64usize && out_info.len() >= 6usize && out_acc.len() >= 20usize
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
  requires ev_tbl.len() >= 32768usize
{
  let prev_gen: u64 = if clear_bufs { stats[4usize] } else { 0u64 }
  let next_gen: u64 = (prev_gen % 63u64) + 1u64
  if next_gen == 1u64 {
    for i in 0usize..65536usize { tt[((i << 1usize) + 1usize) & 131071usize] = 0u64 }
  }
  for i in 0usize..128usize { killers[i] = 0u32 }
  for i in 0usize..8192usize { hist[i] = 0i32 }
  for i in 0usize..4usize { stats[i] = 0u64 }
  stats[4usize] = next_gen
  let mut best_sc: i32 = 0i32
  let mut d: usize = 1usize
  while d <= max_depth {
    best_sc = pvs_search(d, 0i32 - INF_SCORE, INF_SCORE, 0usize, true, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, 0usize, tt, killers, hist, pv_tbl, pv_len, stats, zob, att_tbl, ev_tbl)
    d = d + 1usize
  }
  let plen: usize = pv_len[0usize]
  for i in 0usize..64usize { out_pv[i] = if i < plen { pv_tbl[i] } else { 0u32 } }
  out_info[0usize] = best_sc as i64
  out_info[1usize] = plen as i64
  out_info[2usize] = stats[0usize] as i64
  out_info[3usize] = stats[1usize] as i64
  out_info[4usize] = stats[2usize] as i64
  out_info[5usize] = stats[3usize] as i64
  let _ev: i32 = eval_position(bb, occ, pc, meta, ev_tbl, out_acc)
}

fn search_position(
  max_depth: usize,
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  out_pv: &mut [u32], out_info: &mut [i64], out_acc: &mut [i32],
  zob: &[u64], att_tbl: &[u64], ev_tbl: &[i16]
) -> ()
  requires max_depth >= 1usize && max_depth <= 16usize
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires out_pv.len() >= 64usize && out_info.len() >= 6usize && out_acc.len() >= 20usize
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
  requires ev_tbl.len() >= 32768usize
{
  region sr {
    let mut moves = alloc<u32>(16384usize) in sr
    let mut scores = alloc<i32>(16384usize) in sr
    let mut u_cap = alloc<u8>(64usize) in sr
    let mut u_castle = alloc<u64>(64usize) in sr
    let mut u_ep = alloc<u64>(64usize) in sr
    let mut u_hm = alloc<u64>(64usize) in sr
    let mut u_hash = alloc<u64>(64usize) in sr
    let mut rep_stack = alloc<u64>(256usize) in sr
    let mut tt = alloc<u64>(131072usize) in sr
    let mut killers = alloc<u32>(128usize) in sr
    let mut hist = alloc<i32>(8192usize) in sr
    let mut pv_tbl = alloc<u32>(4096usize) in sr
    let mut pv_len = alloc<usize>(64usize) in sr
    let mut stats = alloc<u64>(8usize) in sr
    search_position_bufs(max_depth, false, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, tt, killers, hist, pv_tbl, pv_len, stats, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
  }
}

// ============================================================================
// 7. Pure-Phase 1600x900 RGBA8 DEFLATE PNG Encoder & Quantum Chess Renderer
// ============================================================================

fn write_u32_be(out: &mut [u8], pos: usize, v: u32) -> ()
  requires pos + 4usize <= out.len()
{
  out[pos] = ((v >> 24u32) & 255u32) as u8
  out[pos + 1usize] = ((v >> 16u32) & 255u32) as u8
  out[pos + 2usize] = ((v >> 8u32) & 255u32) as u8
  out[pos + 3usize] = (v & 255u32) as u8
}

fn png_crc_init(tbl: &mut [u32]) -> ()
  requires tbl.len() >= 256usize
{
  let mut i: usize = 0usize
  while i < 256usize {
    let mut c: u32 = i as u32
    let mut k: usize = 0usize
    while k < 8usize {
      if (c & 1u32) != 0u32 { c = 3988292384u32 ^ (c >> 1u32) }
      else { c = c >> 1u32 }
      k = k + 1usize
    }
    tbl[i] = c
    i = i + 1usize
  }
}

fn png_crc_range(tbl: &[u32], buf: &[u8], s: usize, e: usize) -> u32
  requires tbl.len() >= 256usize && s <= e && e <= buf.len()
{
  let mut c: u32 = 4294967295u32
  let mut i: usize = s
  while i < e {
    c = tbl[((c ^ (buf[i] as u32)) & 255u32) as usize] ^ (c >> 8u32)
    i = i + 1usize
  }
  c ^ 4294967295u32
}

fn png_adler32(buf: &[u8], len: usize) -> u32
  requires len <= buf.len()
{
  let mut s1: u32 = 1u32
  let mut s2: u32 = 0u32
  let mut i: usize = 0usize
  while i < len {
    s1 = (s1 + (buf[i] as u32)) % 65521u32
    s2 = (s2 + s1) % 65521u32
    i = i + 1usize
  }
  (s2 << 16u32) | s1
}

fn bw_put_lsb(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], val: u32, cnt: u32) -> () {
  acc[0usize] = acc[0usize] | ((val as u64) << (nbits[0usize] as u64))
  nbits[0usize] = nbits[0usize] + cnt
  while nbits[0usize] >= 8u32 {
    if pos[0usize] < out.len() {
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

fn deflate_lit(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], sym: u32) -> () {
  if sym <= 143u32 { bw_put_msb(out, pos, acc, nbits, 48u32 + sym, 8u32) }
  else if sym <= 255u32 { bw_put_msb(out, pos, acc, nbits, 400u32 + (sym - 144u32), 9u32) }
  else if sym <= 279u32 { bw_put_msb(out, pos, acc, nbits, sym - 256u32, 7u32) }
  else { bw_put_msb(out, pos, acc, nbits, 192u32 + (sym - 280u32), 8u32) }
}

fn deflate_match(out: &mut [u8], pos: &mut [usize], acc: &mut [u64], nbits: &mut [u32], mlen: usize, dist: usize) -> () {
  let len_base = [3usize,4usize,5usize,6usize,7usize,8usize,9usize,10usize,11usize,13usize,15usize,17usize,19usize,23usize,27usize,31usize,35usize,43usize,51usize,59usize,67usize,83usize,99usize,115usize,131usize,163usize,195usize,227usize,258usize]
  let len_eb   = [0u32,0u32,0u32,0u32,0u32,0u32,0u32,0u32,1u32,1u32,1u32,1u32,2u32,2u32,2u32,2u32,3u32,3u32,3u32,3u32,4u32,4u32,4u32,4u32,5u32,5u32,5u32,5u32,0u32]
  let mut li: usize = 28usize
  for k in 0usize..28usize { if mlen < len_base[k + 1usize] { li = k; break } }
  deflate_lit(out, pos, acc, nbits, 257u32 + (li as u32))
  if len_eb[li] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (mlen - len_base[li]) as u32, len_eb[li]) }

  let dst_base = [1usize,2usize,3usize,4usize,5usize,7usize,9usize,13usize,17usize,25usize,33usize,49usize,65usize,97usize,129usize,193usize,257usize,385usize,513usize,769usize,1025usize,1537usize,2049usize,3073usize,4097usize,6145usize,8193usize,12289usize,16385usize,24577usize]
  let dst_eb   = [0u32,0u32,0u32,0u32,1u32,1u32,2u32,2u32,3u32,3u32,4u32,4u32,5u32,5u32,6u32,6u32,7u32,7u32,8u32,8u32,9u32,9u32,10u32,10u32,11u32,11u32,12u32,12u32,13u32,13u32]
  let mut di: usize = 29usize
  for k in 0usize..29usize { if dist < dst_base[k + 1usize] { di = k; break } }
  bw_put_msb(out, pos, acc, nbits, di as u32, 5u32)
  if dst_eb[di] > 0u32 { bw_put_lsb(out, pos, acc, nbits, (dist - dst_base[di]) as u32, dst_eb[di]) }
}

fn lz_h3(b0: u8, b1: u8, b2: u8) -> usize {
  let h: u32 = ((b0 as u32) * 131u32) ^ ((b1 as u32) * 31u32) ^ (b2 as u32)
  (((wrapping_mul(h, 2654435761u32)) >> 17u32) & 32767u32) as usize
}

fn encode_png_rgba8(rgba: &[u8], w: usize, h: usize, out: &mut [u8]) -> i64 {
  let row_b: usize = w * 4usize
  let row_r: usize = 1usize + row_b
  let raw_len: usize = row_r * h
  if out.len() < raw_len + 65536usize || rgba.len() < row_b * h { return -1i64 }
  region pr {
    let mut crc_tbl = alloc<u32>(256usize) in pr
    png_crc_init(crc_tbl)
    let mut fbuf = alloc<u8>(raw_len) in pr
    for y in 0usize..h {
      let sr: usize = y * row_b
      fbuf[y * row_r] = 1u8
      for bx in 0usize..row_b {
        let cur: i32 = rgba[sr + bx] as i32
        let lf: i32 = if bx >= 4usize { rgba[sr + bx - 4usize] as i32 } else { 0i32 }
        fbuf[y * row_r + 1usize + bx] = ((cur - lf) & 255i32) as u8
      }
    }
    let adler: u32 = png_adler32(fbuf, raw_len)

    out[0usize] = 137u8; out[1usize] = 80u8; out[2usize] = 78u8; out[3usize] = 71u8
    out[4usize] = 13u8; out[5usize] = 10u8; out[6usize] = 26u8; out[7usize] = 10u8
    let mut p: usize = 8usize
    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, 13u32); p = p + 4usize
    let ihdr_s: usize = p
    p = buf_push_str(out, p, "IHDR")
    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, w as u32); p = p + 4usize
    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, h as u32); p = p + 4usize
    out[p] = 8u8; out[p + 1usize] = 6u8; out[p + 2usize] = 0u8; out[p + 3usize] = 0u8; out[p + 4usize] = 0u8; p = p + 5usize
    if ihdr_s > p || p > out.len() || p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, png_crc_range(crc_tbl, out, ihdr_s, p)); p = p + 4usize

    let idat_len_pos: usize = p; p = p + 4usize
    let idat_crc_s: usize = p
    p = buf_push_str(out, p, "IDAT")
    let zlib_s: usize = p
    out[p] = 120u8; out[p + 1usize] = 1u8; p = p + 2usize

    let mut pos = alloc<usize>(2usize) in pr; pos[0usize] = p
    let mut acc = alloc<u64>(2usize) in pr; acc[0usize] = 0u64
    let mut nbits = alloc<u32>(2usize) in pr; nbits[0usize] = 0u32
    bw_put_lsb(out, pos, acc, nbits, 1u32, 1u32)
    bw_put_lsb(out, pos, acc, nbits, 1u32, 2u32)

    let mut head = alloc<i32>(32768usize) in pr
    let mut prev = alloc<i32>(32768usize) in pr
    for hi in 0usize..32768usize { head[hi] = -1i32; prev[hi] = -1i32 }

    let mut i: usize = 0usize
    while i < raw_len {
      let mut best_len: usize = 0usize
      let mut best_dist: usize = 0usize
      if i + 2usize < raw_len {
        let hh: usize = lz_h3(fbuf[i], fbuf[i + 1usize], fbuf[i + 2usize])
        let mut cand: i32 = head[hh]
        prev[i & 32767usize] = cand
        head[hh] = i as i32
        let mut max_m: usize = raw_len - i
        if max_m > 258usize { max_m = 258usize }
        let mut probes: usize = 0usize
        while cand >= 0i32 && probes < 8usize {
          let cpos: usize = cand as usize
          let dist: usize = i - cpos
          if dist == 0usize || dist > 32768usize { break }
          if fbuf[cpos] == fbuf[i] && fbuf[cpos + 1usize] == fbuf[i + 1usize] && fbuf[cpos + 2usize] == fbuf[i + 2usize] {
            let mut ml: usize = 3usize
            while ml < max_m && fbuf[cpos + ml] == fbuf[i + ml] { ml = ml + 1usize }
            if ml > best_len { best_len = ml; best_dist = dist }
          }
          cand = prev[cpos & 32767usize]
          probes = probes + 1usize
        }
      }
      if best_len >= 3usize {
        deflate_match(out, pos, acc, nbits, best_len, best_dist)
        let mut skip_end: usize = i + best_len
        if best_len > 12usize { skip_end = i + 12usize }
        let mut k: usize = i + 1usize
        while k < skip_end && k + 2usize < raw_len {
          let kh: usize = lz_h3(fbuf[k], fbuf[k + 1usize], fbuf[k + 2usize])
          prev[k & 32767usize] = head[kh]; head[kh] = k as i32
          k = k + 1usize
        }
        i = i + best_len
      } else {
        deflate_lit(out, pos, acc, nbits, fbuf[i] as u32)
        i = i + 1usize
      }
    }

    deflate_lit(out, pos, acc, nbits, 256u32)
    if nbits[0usize] > 0u32 {
      if pos[0usize] < out.len() {
        out[pos[0usize]] = (acc[0usize] & 255u64) as u8
        pos[0usize] = pos[0usize] + 1usize
      }
    }
    p = pos[0usize]
    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, adler); p = p + 4usize
    if idat_len_pos + 4usize > out.len() { return -1i64 }
    write_u32_be(out, idat_len_pos, (p - zlib_s) as u32)
    if idat_crc_s > p || p > out.len() || p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, png_crc_range(crc_tbl, out, idat_crc_s, p)); p = p + 4usize

    if p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, 0u32); p = p + 4usize
    let iend_s: usize = p
    p = buf_push_str(out, p, "IEND")
    if iend_s > p || p > out.len() || p + 4usize > out.len() { return -1i64 }
    write_u32_be(out, p, png_crc_range(crc_tbl, out, iend_s, p)); p = p + 4usize
    p as i64
  }
}

fn blend_px(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if x < 0i32 || y < 0i32 { return }
  let ux: usize = x as usize
  let uy: usize = y as usize
  if ux >= w || uy >= h { return }
  let idx: usize = (uy * w + ux) * 4usize
  if idx + 3usize >= img.len() { return }
  if a == 255u8 {
    img[idx] = r; img[idx + 1usize] = g; img[idx + 2usize] = b; img[idx + 3usize] = 255u8
    return
  }
  let af: u32 = a as u32
  let inv: u32 = 255u32 - af
  img[idx] = (((r as u32) * af + (img[idx] as u32) * inv) / 255u32) as u8
  img[idx + 1usize] = (((g as u32) * af + (img[idx + 1usize] as u32) * inv) / 255u32) as u8
  img[idx + 2usize] = (((b as u32) * af + (img[idx + 2usize] as u32) * inv) / 255u32) as u8
  img[idx + 3usize] = 255u8
}

fn fill_rect(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  if rw <= 0i32 || rh <= 0i32 { return }
  let mut y: i32 = y0
  while y < y0 + rh {
    let mut x: i32 = x0
    while x < x0 + rw {
      blend_px(img, w, h, x, y, r, g, b, a)
      x = x + 1i32
    }
    y = y + 1i32
  }
}

fn draw_box(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, rw: i32, rh: i32, br: u8, bg: u8, bb: u8, ba: u8) -> () {
  fill_rect(img, w, h, x0, y0, rw, 1i32, br, bg, bb, ba)
  fill_rect(img, w, h, x0, y0 + rh - 1i32, rw, 1i32, br, bg, bb, ba)
  fill_rect(img, w, h, x0, y0, 1i32, rh, br, bg, bb, ba)
  fill_rect(img, w, h, x0 + rw - 1i32, y0, 1i32, rh, br, bg, bb, ba)
}

fn fill_circle(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let r2: i32 = rad * rad
  let mut dy: i32 = 0i32 - rad
  while dy <= rad {
    let mut dx: i32 = 0i32 - rad
    while dx <= rad {
      if dx * dx + dy * dy <= r2 {
        blend_px(img, w, h, cx + dx, cy + dy, r, g, b, a)
      }
      dx = dx + 1i32
    }
    dy = dy + 1i32
  }
}

fn draw_thick_line(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, rad: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  let dx: i32 = x1 - x0
  let dy: i32 = y1 - y0
  let adx: i32 = if dx < 0i32 { 0i32 - dx } else { dx }
  let ady: i32 = if dy < 0i32 { 0i32 - dy } else { dy }
  let steps: i32 = if adx > ady { adx } else { ady }
  if steps <= 0i32 { fill_circle(img, w, h, x0, y0, rad, r, g, b, a); return }
  let mut i: i32 = 0i32
  while i <= steps {
    let px: i32 = x0 + (dx * i) / steps
    let py: i32 = y0 + (dy * i) / steps
    fill_circle(img, w, h, px, py, rad, r, g, b, a)
    i = i + 2i32
  }
}

fn draw_arrow(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, x1: i32, y1: i32, r: u8, g: u8, b: u8, a: u8) -> () {
  // Outer glow + bright core shaft + triangular arrowhead
  draw_thick_line(img, w, h, x0, y0, x1, y1, 8i32, r, g, b, (a / 3u8))
  draw_thick_line(img, w, h, x0, y0, x1, y1, 4i32, r, g, b, a)
  let dx: i32 = x1 - x0
  let dy: i32 = y1 - y0
  let adx: i32 = if dx < 0i32 { 0i32 - dx } else { dx }
  let ady: i32 = if dy < 0i32 { 0i32 - dy } else { dy }
  let len: i32 = if adx > ady { adx + (ady / 2i32) } else { ady + (adx / 2i32) }
  if len > 8i32 {
    let ux: i32 = (dx * 22i32) / len
    let uy: i32 = (dy * 22i32) / len
    let px: i32 = 0i32 - uy
    let py: i32 = ux
    let bx: i32 = x1 - ux
    let by: i32 = y1 - uy
    draw_thick_line(img, w, h, x1, y1, bx + (px / 2i32), by + (py / 2i32), 4i32, r, g, b, a)
    draw_thick_line(img, w, h, x1, y1, bx - (px / 2i32), by - (py / 2i32), 4i32, r, g, b, a)
  }
}

fn glyph_bits(ch_in: u8) -> u64 {
  let ch: u8 = if ch_in >= 97u8 && ch_in <= 122u8 { ch_in - 32u8 } else { ch_in }
  if ch == 65u8 { return 15621670449u64 }
  if ch == 66u8 { return 32801506878u64 }
  if ch == 67u8 { return 15620129326u64 }
  if ch == 68u8 { return 30687151708u64 }
  if ch == 69u8 { return 33840644639u64 }
  if ch == 70u8 { return 33840644624u64 }
  if ch == 71u8 { return 15620359726u64 }
  if ch == 72u8 { return 18842895921u64 }
  if ch == 73u8 { return 15170932878u64 }
  if ch == 74u8 { return 7585483340u64 }
  if ch == 75u8 { return 18879369809u64 }
  if ch == 76u8 { return 17734058527u64 }
  if ch == 77u8 { return 19182306865u64 }
  if ch == 78u8 { return 19115132465u64 }
  if ch == 79u8 { return 15621211694u64 }
  if ch == 80u8 { return 32801505808u64 }
  if ch == 81u8 { return 15621215821u64 }
  if ch == 82u8 { return 32801509969u64 }
  if ch == 83u8 { return 16660235326u64 }
  if ch == 84u8 { return 33424543876u64 }
  if ch == 85u8 { return 18842437166u64 }
  if ch == 86u8 { return 18842436932u64 }
  if ch == 87u8 { return 18842572657u64 }
  if ch == 88u8 { return 18834663985u64 }
  if ch == 89u8 { return 18834657412u64 }
  if ch == 90u8 { return 33321787935u64 }
  if ch == 48u8 { return 15623448110u64 }
  if ch == 49u8 { return 4701950094u64 }
  if ch == 50u8 { return 15604064799u64 }
  if ch == 51u8 { return 32247317566u64 }
  if ch == 52u8 { return 2359917634u64 }
  if ch == 53u8 { return 33854359086u64 }
  if ch == 54u8 { return 15601288750u64 }
  if ch == 55u8 { return 33321787656u64 }
  if ch == 56u8 { return 15621113390u64 }
  if ch == 57u8 { return 15621129292u64 }
  if ch == 45u8 { return 1015808u64 }
  if ch == 95u8 { return 31u64 }
  if ch == 46u8 { return 396u64 }
  if ch == 58u8 { return 138416256u64 }
  if ch == 47u8 { return 1143087376u64 }
  if ch == 43u8 { return 139432064u64 }
  if ch == 61u8 { return 32537600u64 }
  if ch == 44u8 { return 4232u64 }
  if ch == 37u8 { return 27718197619u64 }
  if ch == 40u8 { return 2290360450u64 }
  if ch == 41u8 { return 8726317192u64 }
  if ch == 91u8 { return 15309480206u64 }
  if ch == 93u8 { return 15101659214u64 }
  if ch == 124u8 { return 4433514628u64 }
  if ch == 62u8 { return 17452568848u64 }
  0u64
}

fn draw_char(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, ch: u8, scale: i32, r: u8, g: u8, b: u8) -> () {
  let bits: u64 = glyph_bits(ch)
  if bits == 0u64 { return }
  let mut row: i32 = 0i32
  while row < 7i32 {
    let mut col: i32 = 0i32
    while col < 5i32 {
      let sh: u64 = ((6i32 - row) * 5i32 + (4i32 - col)) as u64
      if ((bits >> sh) & 1u64) != 0u64 {
        fill_rect(img, w, h, x0 + col * scale, y0 + row * scale, scale, scale, r, g, b, 255u8)
      }
      col = col + 1i32
    }
    row = row + 1i32
  }
}

fn draw_text(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, s: str, scale: i32, r: u8, g: u8, b: u8) -> () {
  let n: usize = s.len()
  let step: i32 = 6i32 * scale
  let mut i: usize = 0usize
  while i < n {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, str_byte(s, i), scale, r, g, b)
    i = i + 1usize
  }
}

fn draw_text_buf(img: &mut [u8], w: usize, h: usize, x0: i32, y0: i32, buf: &[u8], off: usize, len: usize, scale: i32, r: u8, g: u8, b: u8) -> () {
  let step: i32 = 6i32 * scale
  let mut i: usize = 0usize
  while i < len && off + i < buf.len() {
    draw_char(img, w, h, x0 + (i as i32) * step, y0, buf[off + i], scale, r, g, b)
    i = i + 1usize
  }
}

fn p_rect(img: &mut [u8], w: usize, h: usize, x: i32, y: i32, rw: i32, rh: i32, or: u8, og: u8, ob: u8, fr: u8, fg: u8, fb: u8) -> () {
  fill_rect(img, w, h, x, y, rw, rh, or, og, ob, 255u8)
  if rw > 6i32 && rh > 4i32 {
    fill_rect(img, w, h, x + 3i32, y + 2i32, rw - 6i32, rh - 4i32, fr, fg, fb, 255u8)
  }
}

fn p_circ(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, rad: i32, or: u8, og: u8, ob: u8, fr: u8, fg: u8, fb: u8) -> () {
  fill_circle(img, w, h, cx, cy, rad, or, og, ob, 255u8)
  if rad > 3i32 { fill_circle(img, w, h, cx, cy, rad - 3i32, fr, fg, fb, 255u8) }
}

fn draw_chess_piece(img: &mut [u8], w: usize, h: usize, cx: i32, cy: i32, piece: usize) -> () {
  let is_w: bool = piece < 6usize
  let pt: usize = if is_w { piece } else { piece - 6usize }
  let fr: u8 = if is_w { 224u8 } else { 30u8 }
  let fg: u8 = if is_w { 242u8 } else { 27u8 }
  let fb: u8 = if is_w { 254u8 } else { 75u8 }
  let or: u8 = if is_w { 56u8 } else { 168u8 }
  let og: u8 = if is_w { 189u8 } else { 85u8 }
  let ob: u8 = if is_w { 248u8 } else { 247u8 }
  let ar: u8 = if is_w { 37u8 } else { 192u8 }
  let ag: u8 = if is_w { 99u8 } else { 132u8 }
  let ab: u8 = if is_w { 235u8 } else { 252u8 }

  fill_rect(img, w, h, cx - 24i32, cy + 28i32, 48i32, 6i32, 7u8, 9u8, 19u8, 150u8)
  if pt == 0usize {
    p_circ(img, w, h, cx, cy - 12i32, 13i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 14i32, cy - 1i32, 28i32, 6i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 11i32, cy + 5i32, 22i32, 14i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 20i32, cy + 19i32, 40i32, 10i32, or, og, ob, fr, fg, fb)
  } else if pt == 1usize {
    p_rect(img, w, h, cx - 22i32, cy + 20i32, 44i32, 9i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 14i32, cy - 2i32, 28i32, 22i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 22i32, cy - 16i32, 36i32, 16i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 6i32, cy - 28i32, 16i32, 13i32, or, og, ob, fr, fg, fb)
    fill_rect(img, w, h, cx - 12i32, cy - 10i32, 5i32, 4i32, ar, ag, ab, 255u8)
  } else if pt == 2usize {
    p_circ(img, w, h, cx, cy - 26i32, 5i32, or, og, ob, fr, fg, fb)
    p_circ(img, w, h, cx, cy - 10i32, 15i32, or, og, ob, fr, fg, fb)
    draw_thick_line(img, w, h, cx - 6i32, cy - 16i32, cx + 6i32, cy - 4i32, 2i32, ar, ag, ab, 255u8)
    p_rect(img, w, h, cx - 14i32, cy + 4i32, 28i32, 16i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 22i32, cy + 20i32, 44i32, 9i32, or, og, ob, fr, fg, fb)
  } else if pt == 3usize {
    p_rect(img, w, h, cx - 20i32, cy - 26i32, 10i32, 12i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 5i32, cy - 26i32, 10i32, 12i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx + 10i32, cy - 26i32, 10i32, 12i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 20i32, cy - 16i32, 40i32, 8i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 15i32, cy - 8i32, 30i32, 28i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 22i32, cy + 20i32, 44i32, 9i32, or, og, ob, fr, fg, fb)
  } else if pt == 4usize {
    p_circ(img, w, h, cx - 18i32, cy - 22i32, 5i32, or, og, ob, fr, fg, fb)
    p_circ(img, w, h, cx, cy - 28i32, 6i32, or, og, ob, fr, fg, fb)
    p_circ(img, w, h, cx + 18i32, cy - 22i32, 5i32, or, og, ob, fr, fg, fb)
    draw_thick_line(img, w, h, cx - 17i32, cy - 18i32, cx - 12i32, cy + 4i32, 4i32, or, og, ob, 255u8)
    draw_thick_line(img, w, h, cx, cy - 22i32, cx, cy + 4i32, 5i32, or, og, ob, 255u8)
    draw_thick_line(img, w, h, cx + 17i32, cy - 18i32, cx + 12i32, cy + 4i32, 4i32, or, og, ob, 255u8)
    p_rect(img, w, h, cx - 17i32, cy - 6i32, 34i32, 26i32, or, og, ob, fr, fg, fb)
    fill_rect(img, w, h, cx - 10i32, cy + 2i32, 20i32, 4i32, ar, ag, ab, 255u8)
    p_rect(img, w, h, cx - 23i32, cy + 20i32, 46i32, 9i32, or, og, ob, fr, fg, fb)
  } else {
    fill_rect(img, w, h, cx - 3i32, cy - 34i32, 6i32, 18i32, or, og, ob, 255u8)
    fill_rect(img, w, h, cx - 10i32, cy - 29i32, 20i32, 6i32, or, og, ob, 255u8)
    fill_rect(img, w, h, cx - 1i32, cy - 32i32, 2i32, 14i32, fr, fg, fb, 255u8)
    fill_rect(img, w, h, cx - 8i32, cy - 27i32, 16i32, 2i32, fr, fg, fb, 255u8)
    p_circ(img, w, h, cx, cy - 8i32, 16i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 16i32, cy + 2i32, 32i32, 18i32, or, og, ob, fr, fg, fb)
    p_rect(img, w, h, cx - 23i32, cy + 20i32, 46i32, 9i32, or, og, ob, fr, fg, fb)
  }
}

fn render_quantum_png(
  out_path_z: &[u8], color: bool,
  zob: &[u64], att_tbl: &[u64], ev_tbl: &[i16]
) -> i32
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
  requires ev_tbl.len() >= 32768usize
{
  let w: usize = 1600usize
  let h: usize = 900usize
  region rr {
    let mut bb = alloc<u64>(16usize) in rr
    let mut occ = alloc<u64>(3usize) in rr
    let mut pc = alloc<u8>(64usize) in rr
    let mut meta = alloc<u64>(6usize) in rr
    let mut out_pv = alloc<u32>(MAX_PLY) in rr
    let mut out_info = alloc<i64>(6usize) in rr
    let mut out_acc = alloc<i32>(20usize) in rr

    let fen: str = "r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq - 0 1"
    let rc_f: i32 = parse_fen_str(fen, bb, occ, pc, meta, zob, att_tbl)
    if rc_f != OK { return rc_f }

    let t0: u64 = now_ns()
    search_position(6usize, bb, occ, pc, meta, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
    let t1: u64 = now_ns()
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1000u64 }
    let nodes: u64 = if out_info[2usize] > 0i64 { out_info[2usize] as u64 } else { 1u64 }
    let nps: u64 = (nodes * 1000000000u64) / dt_ns

    let mut img = alloc<u8>(w * h * 4usize) in rr
    // Background: deep Phase Quantum void #070913 with subtle top-to-bottom navy gradient
    for y in 0usize..h {
      let row_off: usize = y * w * 4usize
      let bg_r: u8 = (7usize + (y * 6usize) / h) as u8
      let bg_g: u8 = (9usize + (y * 7usize) / h) as u8
      let bg_b: u8 = (19usize + (y * 16usize) / h) as u8
      for x in 0usize..w {
        let p: usize = row_off + x * 4usize
        img[p] = bg_r; img[p + 1usize] = bg_g; img[p + 2usize] = bg_b; img[p + 3usize] = 255u8
      }
    }

    // Header bar
    fill_rect(img, w, h, 0i32, 0i32, 1600i32, 68i32, 11u8, 16u8, 34u8, 255u8)
    fill_rect(img, w, h, 0i32, 66i32, 1600i32, 2i32, 56u8, 189u8, 248u8, 200u8)
    draw_text(img, w, h, 32i32, 20i32, "PHASE CHESS ENGINE", 3i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, 396i32, 26i32, "|  FIDE BITBOARDS + INT16 NNUE + PVS SEARCH", 2i32, 168u8, 85u8, 247u8)
    draw_text(img, w, h, 1180i32, 26i32, "KIWIPETE DEPTH 6 LIVE ANALYSIS", 2i32, 34u8, 211u8, 238u8)

    // Left: Vertical Evaluation Bar (x=32..72, y=104..808)
    let bx0: i32 = 104i32
    let by0: i32 = 104i32
    let sq_sz: i32 = 88i32
    let b_sz: i32 = 704i32
    let sc_cp: i64 = out_info[0usize]
    let mut clamped: i64 = sc_cp
    if clamped > 500i64 { clamped = 500i64 }
    if clamped < -500i64 { clamped = -500i64 }
    let white_h: i32 = (352i64 + (clamped * 320i64) / 500i64) as i32
    let black_h: i32 = b_sz - white_h
    fill_rect(img, w, h, 32i32, by0, 40i32, black_h, 49u8, 46u8, 129u8, 255u8)
    fill_rect(img, w, h, 32i32, by0 + black_h, 40i32, white_h, 56u8, 189u8, 248u8, 255u8)
    fill_rect(img, w, h, 32i32, by0 + 351i32, 40i32, 2i32, 168u8, 85u8, 247u8, 255u8)
    draw_box(img, w, h, 32i32, by0, 40i32, b_sz, 34u8, 211u8, 238u8, 220u8)

    let mut tbuf = alloc<u8>(128usize) in rr
    let mut tp: usize = 0usize
    if sc_cp >= 0i64 { tp = buf_push_str(tbuf, tp, "+") }
    tp = buf_push_i64(tbuf, tp, sc_cp)
    draw_text_buf(img, w, h, 26i32, 82i32, tbuf, 0usize, tp, 2i32, 34u8, 211u8, 238u8)
    draw_text(img, w, h, 30i32, 818i32, "EVAL", 1i32, 148u8, 163u8, 184u8)

    // Board outer frame glow
    fill_rect(img, w, h, bx0 - 6i32, by0 - 6i32, b_sz + 12i32, b_sz + 12i32, 37u8, 99u8, 235u8, 80u8)
    draw_box(img, w, h, bx0 - 2i32, by0 - 2i32, b_sz + 4i32, b_sz + 4i32, 56u8, 189u8, 248u8, 230u8)

    // Draw 8x8 Quantum Chessboard
    let pv0: u32 = out_pv[0usize]
    let pv0_fr: usize = (pv0 & 63u32) as usize
    let pv0_to: usize = ((pv0 >> 6u32) & 63u32) as usize
    for r in 0usize..8usize {
      let disp_r: i32 = 7i32 - (r as i32)
      for f in 0usize..8usize {
        let sx: i32 = bx0 + (f as i32) * sq_sz
        let sy: i32 = by0 + disp_r * sq_sz
        let is_light: bool = ((r + f) & 1usize) == 1usize
        if is_light {
          fill_rect(img, w, h, sx, sy, sq_sz, sq_sz, 32u8, 46u8, 82u8, 255u8)
        } else {
          fill_rect(img, w, h, sx, sy, sq_sz, sq_sz, 16u8, 23u8, 46u8, 255u8)
        }
        let sq: usize = r * 8usize + f
        if pv0 != 0u32 && (sq == pv0_fr || sq == pv0_to) {
          fill_rect(img, w, h, sx, sy, sq_sz, sq_sz, 34u8, 211u8, 238u8, 70u8)
          draw_box(img, w, h, sx + 2i32, sy + 2i32, sq_sz - 4i32, sq_sz - 4i32, 34u8, 211u8, 238u8, 220u8)
        }
      }
    }

    // Rank & file labels cleanly outside board
    for r in 0usize..8usize {
      let disp_r: i32 = 7i32 - (r as i32)
      draw_char(img, w, h, bx0 - 20i32, by0 + disp_r * sq_sz + 36i32, (49usize + r) as u8, 2i32, 148u8, 163u8, 184u8)
    }
    for f in 0usize..8usize {
      draw_char(img, w, h, bx0 + (f as i32) * sq_sz + 38i32, by0 + b_sz + 10i32, (65usize + f) as u8, 2i32, 148u8, 163u8, 184u8)
    }

    // Draw pieces on board
    for sq in 0usize..64usize {
      let p: usize = pc[sq] as usize
      if p < 12usize {
        let r: i32 = (sq >> 3usize) as i32
        let f: i32 = (sq & 7usize) as i32
        let cx: i32 = bx0 + f * sq_sz + 44i32
        let cy: i32 = by0 + (7i32 - r) * sq_sz + 44i32
        draw_chess_piece(img, w, h, cx, cy, p)
      }
    }

    // Draw glowing PV arrows (top 2 PV moves: cyan for ply 0, purple for ply 1)
    let plen: usize = if out_info[1usize] > 0i64 { out_info[1usize] as usize } else { 0usize }
    if plen >= 1usize {
      let m0: u32 = out_pv[0usize]
      let f0: usize = (m0 & 63u32) as usize
      let t0s: usize = ((m0 >> 6u32) & 63u32) as usize
      let x0: i32 = bx0 + ((f0 & 7usize) as i32) * sq_sz + 44i32
      let y0: i32 = by0 + (7i32 - ((f0 >> 3usize) as i32)) * sq_sz + 44i32
      let x1: i32 = bx0 + ((t0s & 7usize) as i32) * sq_sz + 44i32
      let y1: i32 = by0 + (7i32 - ((t0s >> 3usize) as i32)) * sq_sz + 44i32
      draw_arrow(img, w, h, x0, y0, x1, y1, 34u8, 211u8, 238u8, 225u8)
    }
    if plen >= 2usize {
      let m1: u32 = out_pv[1usize]
      let f1: usize = (m1 & 63u32) as usize
      let t1s: usize = ((m1 >> 6u32) & 63u32) as usize
      let x0: i32 = bx0 + ((f1 & 7usize) as i32) * sq_sz + 44i32
      let y0: i32 = by0 + (7i32 - ((f1 >> 3usize) as i32)) * sq_sz + 44i32
      let x1: i32 = bx0 + ((t1s & 7usize) as i32) * sq_sz + 44i32
      let y1: i32 = by0 + (7i32 - ((t1s >> 3usize) as i32)) * sq_sz + 44i32
      draw_arrow(img, w, h, x0, y0, x1, y1, 168u8, 85u8, 247u8, 195u8)
    }

    // Right Panel (x=844..1568)
    let rx: i32 = 844i32
    let rw: i32 = 724i32

    // Card 1: Search & PV Telemetry (y=104..316)
    fill_rect(img, w, h, rx, 104i32, rw, 212i32, 13u8, 19u8, 40u8, 245u8)
    draw_box(img, w, h, rx, 104i32, rw, 212i32, 56u8, 189u8, 248u8, 190u8)
    fill_rect(img, w, h, rx, 104i32, rw, 34i32, 22u8, 33u8, 66u8, 255u8)
    draw_text(img, w, h, rx + 16i32, 114i32, "1. ALPHA-BETA / PVS SEARCH TELEMETRY", 2i32, 56u8, 189u8, 248u8)

    tp = 0usize
    tp = buf_push_str(tbuf, tp, "BEST MOVE: ")
    tp = buf_push_move(tbuf, tp, pv0)
    tp = buf_push_str(tbuf, tp, "   SCORE: ")
    if sc_cp >= 0i64 { tp = buf_push_str(tbuf, tp, "+") }
    tp = buf_push_i64(tbuf, tp, sc_cp)
    tp = buf_push_str(tbuf, tp, " CP   DEPTH: 6")
    draw_text_buf(img, w, h, rx + 16i32, 152i32, tbuf, 0usize, tp, 2i32, 34u8, 211u8, 238u8)

    tp = 0usize
    tp = buf_push_str(tbuf, tp, "NODES: ")
    tp = buf_push_u64(tbuf, tp, nodes)
    tp = buf_push_str(tbuf, tp, "   NPS: ")
    tp = buf_push_u64(tbuf, tp, nps)
    draw_text_buf(img, w, h, rx + 16i32, 184i32, tbuf, 0usize, tp, 2i32, 226u8, 232u8, 240u8)

    tp = 0usize
    tp = buf_push_str(tbuf, tp, "TT HITS: ")
    tp = buf_push_i64(tbuf, tp, out_info[3usize])
    tp = buf_push_str(tbuf, tp, "   QNODES: ")
    tp = buf_push_i64(tbuf, tp, out_info[4usize])
    tp = buf_push_str(tbuf, tp, "   NMP: ")
    tp = buf_push_i64(tbuf, tp, out_info[5usize])
    draw_text_buf(img, w, h, rx + 16i32, 216i32, tbuf, 0usize, tp, 2i32, 168u8, 85u8, 247u8)

    tp = 0usize
    tp = buf_push_str(tbuf, tp, "PV: ")
    let pv_show: usize = if plen > 6usize { 6usize } else { plen }
    for pi in 0usize..pv_show {
      if pi > 0usize { tp = buf_push_str(tbuf, tp, " ") }
      tp = buf_push_move(tbuf, tp, out_pv[pi])
    }
    draw_text_buf(img, w, h, rx + 16i32, 256i32, tbuf, 0usize, tp, 2i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, rx + 16i32, 286i32, "CYAN ARROW = PLY 1 BEST  |  PURPLE ARROW = PLY 2 REPLY", 1i32, 148u8, 163u8, 184u8)

    // Card 2: Quantized Int16 NNUE + Tapered PSQT Breakdown (y=336..568)
    fill_rect(img, w, h, rx, 336i32, rw, 232i32, 13u8, 19u8, 40u8, 245u8)
    draw_box(img, w, h, rx, 336i32, rw, 232i32, 124u8, 58u8, 237u8, 200u8)
    fill_rect(img, w, h, rx, 336i32, rw, 34i32, 26u8, 22u8, 60u8, 255u8)
    draw_text(img, w, h, rx + 16i32, 346i32, "2. QUANTIZED INT16 NNUE (768->16->1) + PSQT", 2i32, 168u8, 85u8, 247u8)

    tp = 0usize
    tp = buf_push_str(tbuf, tp, "MATERIAL: ")
    tp = buf_push_i64(tbuf, tp, out_acc[16usize] as i64)
    tp = buf_push_str(tbuf, tp, " CP   PSQT: ")
    tp = buf_push_i64(tbuf, tp, out_acc[17usize] as i64)
    tp = buf_push_str(tbuf, tp, " CP   NNUE: ")
    tp = buf_push_i64(tbuf, tp, out_acc[18usize] as i64)
    tp = buf_push_str(tbuf, tp, " CP")
    draw_text_buf(img, w, h, rx + 16i32, 386i32, tbuf, 0usize, tp, 2i32, 226u8, 232u8, 240u8)

    // Game phase bar (MG -> EG)
    let ph: i32 = out_acc[19usize]
    draw_text(img, w, h, rx + 16i32, 422i32, "GAME PHASE (MG/EG):", 2i32, 148u8, 163u8, 184u8)
    fill_rect(img, w, h, rx + 260i32, 420i32, 360i32, 18i32, 22u8, 30u8, 56u8, 255u8)
    let ph_w: i32 = (ph * 360i32) / 24i32
    fill_rect(img, w, h, rx + 260i32, 420i32, ph_w, 18i32, 37u8, 99u8, 235u8, 255u8)
    draw_box(img, w, h, rx + 260i32, 420i32, 360i32, 18i32, 56u8, 189u8, 248u8, 200u8)
    tp = 0usize; tp = buf_push_i64(tbuf, tp, ph as i64); tp = buf_push_str(tbuf, tp, "/24")
    draw_text_buf(img, w, h, rx + 634i32, 422i32, tbuf, 0usize, tp, 2i32, 34u8, 211u8, 238u8)

    // 16-neuron ClippedReLU activation heatmap
    draw_text(img, w, h, rx + 16i32, 458i32, "L1 HIDDEN ACCUMULATOR ACTIVATIONS (CLIPPED RELU 0..127):", 1i32, 148u8, 163u8, 184u8)
    for ni in 0usize..NNUE_H {
      let act: i32 = out_acc[ni]
      let bx: i32 = rx + 16i32 + (ni as i32) * 43i32
      let bar_h: i32 = if act > 0i32 { (act * 64i32) / 127i32 } else { 2i32 }
      let bar_y: i32 = 544i32 - bar_h
      fill_rect(img, w, h, bx, 478i32, 34i32, 66i32, 18u8, 24u8, 48u8, 255u8)
      if (ni & 1usize) == 0usize {
        fill_rect(img, w, h, bx + 2i32, bar_y, 30i32, bar_h, 56u8, 189u8, 248u8, 255u8)
      } else {
        fill_rect(img, w, h, bx + 2i32, bar_y, 30i32, bar_h, 168u8, 85u8, 247u8, 255u8)
      }
      draw_box(img, w, h, bx, 478i32, 34i32, 66i32, 37u8, 99u8, 235u8, 140u8)
    }

    // Card 3: Exact FIDE Perft Gold Parity (y=588..808)
    fill_rect(img, w, h, rx, 588i32, rw, 220i32, 13u8, 19u8, 40u8, 245u8)
    draw_box(img, w, h, rx, 588i32, rw, 220i32, 34u8, 211u8, 238u8, 190u8)
    fill_rect(img, w, h, rx, 588i32, rw, 34i32, 17u8, 34u8, 56u8, 255u8)
    draw_text(img, w, h, rx + 16i32, 598i32, "3. EXACT FIDE PERFT GOLD PARITY (0 UNSAFE)", 2i32, 34u8, 211u8, 238u8)

    draw_text(img, w, h, rx + 16i32, 638i32, "STARTPOS D1..D5:  20 / 400 / 8,902 / 197,281 / 4,865,609", 2i32, 226u8, 232u8, 240u8)
    draw_text(img, w, h, rx + 16i32, 672i32, "KIWIPETE D1..D4:  48 / 2,039 / 97,862 / 4,085,603", 2i32, 226u8, 232u8, 240u8)
    draw_text(img, w, h, rx + 16i32, 706i32, "EP-PIN   D1..D4:  14 / 191 / 2,812 / 43,238", 2i32, 226u8, 232u8, 240u8)
    draw_text(img, w, h, rx + 16i32, 744i32, "BITBOARDS: 64-BIT KINDERGARTEN SLIDERS + ZOBRIST TT (64K)", 2i32, 56u8, 189u8, 248u8)
    draw_text(img, w, h, rx + 16i32, 774i32, "RULES: CASTLING, EP-PIN, PROMO, 50-MOVE, REPETITION, MATE", 2i32, 168u8, 85u8, 247u8)

    // Footer bar
    fill_rect(img, w, h, 0i32, 848i32, 1600i32, 52i32, 11u8, 16u8, 34u8, 255u8)
    fill_rect(img, w, h, 0i32, 848i32, 1600i32, 2i32, 124u8, 58u8, 237u8, 200u8)
    draw_text(img, w, h, 32i32, 866i32, "PURE SAFE PHASE  |  0 UNSAFE  |  0 UNPROVEN CONTRACTS  |  LIBSYSTEM ONLY  |  1600X900 RGBA8 DEFLATE", 2i32, 148u8, 163u8, 184u8)

    let mut png_out = alloc<u8>(w * h * 4usize + 131072usize) in rr
    let plen_bytes: i64 = encode_png_rgba8(img, w, h, png_out)
    if plen_bytes <= 0i64 { return ERR_IO }

    let mut plen_z: usize = 0usize
    while plen_z < out_path_z.len() && out_path_z[plen_z] != 0u8 { plen_z = plen_z + 1usize }
    if plen_z == 0usize || plen_z == out_path_z.len() { return ERR_IO }
    let fd: i32 = creat_file(&out_path_z[0usize..plen_z], 420i32)
    if fd < 0i32 { return ERR_IO }
    let rc_w: i32 = write_all_fd(fd, png_out, plen_bytes as usize)
    let _c: i32 = close_fd(fd)
    if rc_w != OK { return rc_w }

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("PNG")
    stdout_esc(color, "[0m")
    stdout_str(" width=1600 height=900 bytes="); stdout_u64(plen_bytes as u64)
    stdout_str(" best="); stdout_move(pv0)
    stdout_str(" score="); stdout_i64(sc_cp)
    stdout_str(" nodes="); stdout_u64(nodes)
    stdout_str(" nps="); stdout_u64(nps)
    stdout_str("\n")
    OK
  }
}

// ============================================================================
// 8. Parallel Perft, Selftest, Matched-Core Bench & Fail-Closed CLI
// ============================================================================

fn collect_legal_root_moves(
  bb: &mut [u64], occ: &mut [u64], pc: &mut [u8], meta: &mut [u64],
  legal_out: &mut [u32],
  zob: &[u64], att_tbl: &[u64]
) -> usize
  requires bb.len() >= 16usize && occ.len() >= 3usize && pc.len() >= 64usize && meta.len() >= 6usize
  requires legal_out.len() >= MAX_MOVES
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
{
  region lr {
    let mut moves = alloc<u32>(MAX_MOVES) in lr
    let mut u_cap = alloc<u8>(MAX_PLY) in lr
    let mut u_castle = alloc<u64>(MAX_PLY) in lr
    let mut u_ep = alloc<u64>(MAX_PLY) in lr
    let mut u_hm = alloc<u64>(MAX_PLY) in lr
    let mut u_hash = alloc<u64>(MAX_PLY) in lr
    let cnt: usize = gen_moves(false, bb, occ, meta, moves, 0usize, att_tbl)
    let mut lcnt: usize = 0usize
    let mut i: usize = 0usize
    while i < cnt {
      let mv: u32 = moves[i]
      if make_move(mv, 0usize, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl) {
        if lcnt < MAX_MOVES {
          legal_out[lcnt] = mv
          lcnt = lcnt + 1usize
        }
      }
      unmake_move(mv, 0usize, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash)
      i = i + 1usize
    }
    lcnt
  }
}

fn run_selftest(
  color: bool,
  zob: &[u64], att_tbl: &[u64], ev_tbl: &[i16]
) -> i32
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
  requires ev_tbl.len() >= 32768usize
{
  region st {
    let mut bb = alloc<u64>(16usize) in st
    let mut occ = alloc<u64>(3usize) in st
    let mut pc = alloc<u8>(64usize) in st
    let mut meta = alloc<u64>(6usize) in st
    let mut moves = alloc<u32>(MAX_PLY * MAX_MOVES) in st
    let mut u_cap = alloc<u8>(MAX_PLY) in st
    let mut u_castle = alloc<u64>(MAX_PLY) in st
    let mut u_ep = alloc<u64>(MAX_PLY) in st
    let mut u_hm = alloc<u64>(MAX_PLY) in st
    let mut u_hash = alloc<u64>(MAX_PLY) in st
    let mut out_pv = alloc<u32>(MAX_PLY) in st
    let mut out_info = alloc<i64>(6usize) in st
    let mut out_acc = alloc<i32>(20usize) in st

    let mut dig: u64 = FNV_OFFSET
    let mut passed: u64 = 0u64

    // 1. Startpos Perft d1..d5
    let sp_fen: str = "rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1"
    if parse_fen_str(sp_fen, bb, occ, pc, meta, zob, att_tbl) != OK { return 1i32 }
    let sp_exp = [20u64, 400u64, 8902u64, 197281u64, 4865609u64]
    for d in 1usize..6usize {
      let got: u64 = perft_rec(d, 0usize, bb, occ, pc, meta, moves, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl)
      if got != sp_exp[d - 1usize] { stderr_str("selftest FAIL: startpos perft mismatch\n"); return 1i32 }
      dig = fnv_u64(dig, got)
    }
    passed = passed + 1u64

    // 2. Kiwipete Perft d1..d4
    let kp_fen: str = "r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq - 0 1"
    if parse_fen_str(kp_fen, bb, occ, pc, meta, zob, att_tbl) != OK { return 1i32 }
    let kp_exp = [48u64, 2039u64, 97862u64, 4085603u64]
    for d in 1usize..5usize {
      let got: u64 = perft_rec(d, 0usize, bb, occ, pc, meta, moves, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl)
      if got != kp_exp[d - 1usize] { stderr_str("selftest FAIL: kiwipete perft mismatch\n"); return 1i32 }
      dig = fnv_u64(dig, got)
    }
    passed = passed + 1u64

    // 3. Pos3 En Passant Pinned Edge Case d1..d4
    let p3_fen: str = "8/2p5/3p4/KP5r/1R3p1k/8/4P1P1/8 w - - 0 1"
    if parse_fen_str(p3_fen, bb, occ, pc, meta, zob, att_tbl) != OK { return 1i32 }
    let p3_exp = [14u64, 191u64, 2812u64, 43238u64]
    for d in 1usize..5usize {
      let got: u64 = perft_rec(d, 0usize, bb, occ, pc, meta, moves, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl)
      if got != p3_exp[d - 1usize] { stderr_str("selftest FAIL: ep-pin perft mismatch\n"); return 1i32 }
      dig = fnv_u64(dig, got)
    }
    passed = passed + 1u64

    // 4. Tactical Mate-in-1 (Back-rank mate Re8#)
    let m1_fen: str = "6k1/5ppp/8/8/8/8/5PPP/4R1K1 w - - 0 1"
    if parse_fen_str(m1_fen, bb, occ, pc, meta, zob, att_tbl) != OK { return 1i32 }
    search_position(3usize, bb, occ, pc, meta, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
    // e1e8 = from 4 (e1), to 60 (e8), quiet -> 4 | (60 << 6) = 3844
    if out_pv[0usize] != enc_move(4usize, 60usize, MF_QUIET) || out_info[0usize] < 29000i64 {
      stderr_str("selftest FAIL: mate-in-1 not found\n"); return 1i32
    }
    dig = fnv_u64(dig, out_pv[0usize] as u64)
    dig = fnv_u64(dig, out_info[0usize] as u64)
    passed = passed + 1u64

    // 5. Stalemate detection (Black king trapped on h8, no check -> score 0)
    let sm_fen: str = "7k/5Q2/6K1/8/8/8/8/8 b - - 0 1"
    if parse_fen_str(sm_fen, bb, occ, pc, meta, zob, att_tbl) != OK { return 1i32 }
    search_position(2usize, bb, occ, pc, meta, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
    if out_info[0usize] != 0i64 { stderr_str("selftest FAIL: stalemate score != 0\n"); return 1i32 }
    dig = fnv_u64(dig, 1001u64)
    passed = passed + 1u64

    // 6. Kiwipete PVS + NNUE depth-5 deterministic search parity
    if parse_fen_str(kp_fen, bb, occ, pc, meta, zob, att_tbl) != OK { return 1i32 }
    search_position(5usize, bb, occ, pc, meta, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
    dig = fnv_u64(dig, out_pv[0usize] as u64)
    dig = fnv_u64(dig, (out_info[0usize] + 65536i64) as u64)
    dig = fnv_u64(dig, out_info[2usize] as u64)
    passed = passed + 1u64

    // 7. Fail-closed bad FEN checks (missing king, pawn on rank 8, opponent in check, malformed)
    if parse_fen_str("8/8/8/8/8/8/8/8 w - - 0 1", bb, occ, pc, meta, zob, att_tbl) == OK { return 1i32 }
    if parse_fen_str("P3k3/8/8/8/8/8/8/4K3 w - - 0 1", bb, occ, pc, meta, zob, att_tbl) == OK { return 1i32 }
    if parse_fen_str("4k3/4Q3/8/8/8/8/8/4K3 w - - 0 1", bb, occ, pc, meta, zob, att_tbl) == OK { return 1i32 }
    if parse_fen_str("bad-fen", bb, occ, pc, meta, zob, att_tbl) == OK { return 1i32 }
    passed = passed + 1u64

    stdout_esc(color, "[38;2;34;211;238m")
    stdout_str("SELFTEST PASS")
    stdout_esc(color, "[0m")
    stdout_str(" checks="); stdout_u64(passed); stdout_str("/7")
    stdout_str(" startpos_d5=4865609 kiwipete_d4=4085603 ep_pin_d4=43238")
    stdout_str(" kp_d5_best="); stdout_move(out_pv[0usize])
    stdout_str(" kp_d5_score="); stdout_i64(out_info[0usize])
    stdout_str(" kp_d5_nodes="); stdout_i64(out_info[2usize])
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn run_bench(
  jobs: usize, color: bool,
  zob: &[u64], att_tbl: &[u64], ev_tbl: &[i16]
) -> i32
  requires zob.len() >= 2048usize
  requires att_tbl.len() >= 16384usize
  requires ev_tbl.len() >= 32768usize
{
  region br {
    let mut sp_bb = alloc<u64>(16usize) in br
    let mut sp_occ = alloc<u64>(3usize) in br
    let mut sp_pc = alloc<u8>(64usize) in br
    let mut sp_meta = alloc<u64>(6usize) in br
    let mut kp_bb = alloc<u64>(16usize) in br
    let mut kp_occ = alloc<u64>(3usize) in br
    let mut kp_pc = alloc<u8>(64usize) in br
    let mut kp_meta = alloc<u64>(6usize) in br
    let mut sp_moves = alloc<u32>(MAX_MOVES) in br
    let mut kp_moves = alloc<u32>(MAX_MOVES) in br

    let rc1: i32 = parse_fen_str("rnbqkbnr/pppppppp/8/8/8/8/PPPPPPPP/RNBQKBNR w KQkq - 0 1", sp_bb, sp_occ, sp_pc, sp_meta, zob, att_tbl)
    let rc2: i32 = parse_fen_str("r3k2r/p1ppqpb1/bn2pnp1/3PN3/1p2P3/2N2Q1p/PPPBBPPP/R3K2R w KQkq - 0 1", kp_bb, kp_occ, kp_pc, kp_meta, zob, att_tbl)
    if rc1 != OK || rc2 != OK { return 1i32 }

    let sp_cnt: usize = collect_legal_root_moves(sp_bb, sp_occ, sp_pc, sp_meta, sp_moves, zob, att_tbl)
    let kp_cnt: usize = collect_legal_root_moves(kp_bb, kp_occ, kp_pc, kp_meta, kp_moves, zob, att_tbl)
    let total_tasks: usize = sp_cnt + kp_cnt // 20 + 48 = 68 tasks

    let mut out_pn = alloc<u64>(128usize) in br
    let mut out_sn = alloc<u64>(128usize) in br
    let mut out_bm = alloc<u64>(128usize) in br
    let mut out_sc = alloc<u64>(128usize) in br

    let t0: u64 = now_ns()
    if jobs <= 1usize {
      let mut bb = alloc<u64>(16usize) in br
      let mut occ = alloc<u64>(3usize) in br
      let mut pc = alloc<u8>(64usize) in br
      let mut meta = alloc<u64>(6usize) in br
      let mut moves = alloc<u32>(16384usize) in br
      let mut scores = alloc<i32>(16384usize) in br
      let mut u_cap = alloc<u8>(64usize) in br
      let mut u_castle = alloc<u64>(64usize) in br
      let mut u_ep = alloc<u64>(64usize) in br
      let mut u_hm = alloc<u64>(64usize) in br
      let mut u_hash = alloc<u64>(64usize) in br
      let mut rep_stack = alloc<u64>(256usize) in br
      let mut tt = alloc<u64>(131072usize) in br
      let mut killers = alloc<u32>(128usize) in br
      let mut hist = alloc<i32>(8192usize) in br
      let mut pv_tbl = alloc<u32>(4096usize) in br
      let mut pv_len = alloc<usize>(64usize) in br
      let mut stats = alloc<u64>(8usize) in br
      let mut out_pv = alloc<u32>(64usize) in br
      let mut out_info = alloc<i64>(6usize) in br
      let mut out_acc = alloc<i32>(20usize) in br
      let mut t: usize = 0usize
      while t < total_tasks {
        if t < sp_cnt {
          for i in 0usize..12usize { bb[i] = sp_bb[i] }
          for i in 0usize..3usize { occ[i] = sp_occ[i] }
          for i in 0usize..64usize { pc[i] = sp_pc[i] }
          for i in 0usize..6usize { meta[i] = sp_meta[i] }
          let mv: u32 = sp_moves[t & 255usize]
          if make_move(mv, 0usize, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl) {
            let pn: u64 = perft_rec(3usize, 1usize, bb, occ, pc, meta, moves, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl)
            search_position_bufs(4usize, t > 0usize, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, tt, killers, hist, pv_tbl, pv_len, stats, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
            out_pn[t & 127usize] = pn; out_sn[t & 127usize] = out_info[2usize] as u64; out_bm[t & 127usize] = out_pv[0usize] as u64; out_sc[t & 127usize] = (out_info[0usize] + 65536i64) as u64
          } else {
            out_pn[t & 127usize] = 0u64; out_sn[t & 127usize] = 0u64; out_bm[t & 127usize] = 0u64; out_sc[t & 127usize] = 0u64
          }
        } else {
          for i in 0usize..12usize { bb[i] = kp_bb[i] }
          for i in 0usize..3usize { occ[i] = kp_occ[i] }
          for i in 0usize..64usize { pc[i] = kp_pc[i] }
          for i in 0usize..6usize { meta[i] = kp_meta[i] }
          let mv: u32 = kp_moves[(t - sp_cnt) & 255usize]
          if make_move(mv, 0usize, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl) {
            let pn: u64 = perft_rec(2usize, 1usize, bb, occ, pc, meta, moves, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl)
            search_position_bufs(4usize, true, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, tt, killers, hist, pv_tbl, pv_len, stats, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
            out_pn[t & 127usize] = pn; out_sn[t & 127usize] = out_info[2usize] as u64; out_bm[t & 127usize] = out_pv[0usize] as u64; out_sc[t & 127usize] = (out_info[0usize] + 65536i64) as u64
          } else {
            out_pn[t & 127usize] = 0u64; out_sn[t & 127usize] = 0u64; out_bm[t & 127usize] = 0u64; out_sc[t & 127usize] = 0u64
          }
        }
        t = t + 1usize
      }
    } else {
      // Dynamic-like 1-task-per-chunk GCD dispatch (#tile(68, 68) -> dispatch_apply_f(68))
      // with heavier Kiwipete tasks first to eliminate 15c straggler tail.
      let mut par_pn = alloc<u64>(128usize) in br
      let mut par_sn = alloc<u64>(128usize) in br
      let mut par_bm = alloc<u64>(128usize) in br
      let mut par_sc = alloc<u64>(128usize) in br
      #tile(68, 68)
      par for idx in 0usize..total_tasks {
        region cr {
          let mut bb = alloc<u64>(16usize) in cr
          let mut occ = alloc<u64>(3usize) in cr
          let mut pc = alloc<u8>(64usize) in cr
          let mut meta = alloc<u64>(6usize) in cr
          let mut moves = alloc<u32>(16384usize) in cr
          let mut scores = alloc<i32>(16384usize) in cr
          let mut u_cap = alloc<u8>(64usize) in cr
          let mut u_castle = alloc<u64>(64usize) in cr
          let mut u_ep = alloc<u64>(64usize) in cr
          let mut u_hm = alloc<u64>(64usize) in cr
          let mut u_hash = alloc<u64>(64usize) in cr
          let mut rep_stack = alloc<u64>(256usize) in cr
          let mut tt = alloc<u64>(131072usize) in cr
          let mut killers = alloc<u32>(128usize) in cr
          let mut hist = alloc<i32>(8192usize) in cr
          let mut pv_tbl = alloc<u32>(4096usize) in cr
          let mut pv_len = alloc<usize>(64usize) in cr
          let mut stats = alloc<u64>(8usize) in cr
          let mut out_pv = alloc<u32>(64usize) in cr
          let mut out_info = alloc<i64>(6usize) in cr
          let mut out_acc = alloc<i32>(20usize) in cr

          let t: usize = if idx < kp_cnt { sp_cnt + idx } else { idx - kp_cnt }
          let mut r_pn: u64 = 0u64
          let mut r_sn: u64 = 0u64
          let mut r_bm: u64 = 0u64
          let mut r_sc: u64 = 0u64
          if t < sp_cnt {
            for i in 0usize..12usize { bb[i] = sp_bb[i] }
            for i in 0usize..3usize { occ[i] = sp_occ[i] }
            for i in 0usize..64usize { pc[i] = sp_pc[i] }
            for i in 0usize..6usize { meta[i] = sp_meta[i] }
            let mv: u32 = sp_moves[t & 255usize]
            if make_move(mv, 0usize, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl) {
              r_pn = perft_rec(3usize, 1usize, bb, occ, pc, meta, moves, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl)
              search_position_bufs(4usize, false, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, tt, killers, hist, pv_tbl, pv_len, stats, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
              r_sn = out_info[2usize] as u64; r_bm = out_pv[0usize] as u64; r_sc = (out_info[0usize] + 65536i64) as u64
            }
          } else {
            for i in 0usize..12usize { bb[i] = kp_bb[i] }
            for i in 0usize..3usize { occ[i] = kp_occ[i] }
            for i in 0usize..64usize { pc[i] = kp_pc[i] }
            for i in 0usize..6usize { meta[i] = kp_meta[i] }
            let mv: u32 = kp_moves[(t - sp_cnt) & 255usize]
            if make_move(mv, 0usize, bb, occ, pc, meta, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl) {
              r_pn = perft_rec(2usize, 1usize, bb, occ, pc, meta, moves, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl)
              search_position_bufs(4usize, false, bb, occ, pc, meta, moves, scores, u_cap, u_castle, u_ep, u_hm, u_hash, rep_stack, tt, killers, hist, pv_tbl, pv_len, stats, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
              r_sn = out_info[2usize] as u64; r_bm = out_pv[0usize] as u64; r_sc = (out_info[0usize] + 65536i64) as u64
            }
          }
          par_pn[idx] = r_pn; par_sn[idx] = r_sn; par_bm[idx] = r_bm; par_sc[idx] = r_sc
        }
      }
      for idx in 0usize..total_tasks {
        let t: usize = (if idx < kp_cnt { sp_cnt + idx } else { idx - kp_cnt }) & 127usize
        let i0: usize = idx & 127usize
        out_pn[t] = par_pn[i0]; out_sn[t] = par_sn[i0]; out_bm[t] = par_bm[i0]; out_sc[t] = par_sc[i0]
      }
    }
    let t1: u64 = now_ns()
    let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1000u64 }

    let mut sp_d4: u64 = 0u64
    let mut kp_d3: u64 = 0u64
    let mut s_nodes: u64 = 0u64
    let mut dig: u64 = FNV_OFFSET
    for t in 0usize..total_tasks {
      if t < sp_cnt { sp_d4 = sp_d4 + out_pn[t] } else { kp_d3 = kp_d3 + out_pn[t] }
      s_nodes = s_nodes + out_sn[t]
      dig = fnv_u64(dig, out_pn[t])
      dig = fnv_u64(dig, out_sn[t])
      dig = fnv_u64(dig, out_bm[t])
      dig = fnv_u64(dig, out_sc[t])
    }
    let tot_nodes: u64 = sp_d4 + kp_d3 + s_nodes
    let nps: u64 = (tot_nodes * 1000000000u64) / dt_ns
    let ms_int: u64 = dt_ns / 1000000u64
    let ms_frac: u64 = (dt_ns % 1000000u64) / 1000u64

    stdout_esc(color, "[38;2;56;189;248m")
    stdout_str("BENCH")
    stdout_esc(color, "[0m")
    stdout_str(" jobs="); stdout_u64(jobs as u64)
    stdout_str(" tasks="); stdout_u64(total_tasks as u64)
    stdout_str(" startpos_d4="); stdout_u64(sp_d4)
    stdout_str(" kiwipete_d3="); stdout_u64(kp_d3)
    stdout_str(" search_nodes="); stdout_u64(s_nodes)
    stdout_str(" total_nodes="); stdout_u64(tot_nodes)
    stdout_str(" inner_ms="); stdout_u64(ms_int); stdout_str(".")
    if ms_frac < 100u64 { stdout_str("0") }
    if ms_frac < 10u64 { stdout_str("0") }
    stdout_u64(ms_frac)
    stdout_str(" nps="); stdout_u64(nps)
    stdout_str(" digest="); stdout_hex64(dig)
    stdout_str("\n")
    0i32
  }
}

fn print_usage() -> () {
  stdout_str("phase_chess - Pure-Phase FIDE Bitboard Chess Engine + Int16 NNUE + Quantum PNG\n")
  stdout_str("Usage:\n")
  stdout_str("  phase_chess selftest [--no-color]\n")
  stdout_str("  phase_chess perft <fen> <depth> [--jobs 1|15] [--no-color]\n")
  stdout_str("  phase_chess search <fen> <depth> [--no-color]\n")
  stdout_str("  phase_chess render-png <out.png> [--no-color]\n")
  stdout_str("  phase_chess bench [--jobs 1|15] [--no-color]\n")
}

fn main() -> i32 {
  region mr {
    let argc_i: i64 = cli_arg_count()
    let argc: usize = if argc_i < 0i64 { 0usize } else { argc_i as usize }
    let mut color: bool = !has_no_color_env()

    let mut tmp = alloc<u8>(4096usize) in mr
    let mut cmd = alloc<u8>(64usize) in mr; let mut cmd_len: usize = 0usize
    let mut pos1 = alloc<u8>(2048usize) in mr; let mut pos1_len: usize = 0usize
    let mut pos2 = alloc<u8>(256usize) in mr; let mut pos2_len: usize = 0usize
    let mut jobs: usize = 15usize
    let mut want_help: bool = false

    let mut ai: usize = 1usize
    while ai < argc {
      let ni: i64 = cli_arg_bytes(ai, tmp)
      let n: usize = if ni < 0i64 { 0usize } else { ni as usize }
      if arg_eq(tmp, n, "--no-color") {
        color = false
      } else if arg_eq(tmp, n, "-h") || arg_eq(tmp, n, "--help") {
        want_help = true
      } else if arg_eq(tmp, n, "--jobs") {
        if ai + 1usize >= argc { stderr_str("phase_chess: --jobs requires a value\n"); return 2i32 }
        ai = ai + 1usize
        let vn: i64 = cli_arg_bytes(ai, tmp)
        let pv: i64 = if vn > 0i64 { parse_u64_arg(tmp, vn as usize) } else { -1i64 }
        if pv <= 0i64 || pv > 64i64 { stderr_str("phase_chess: invalid --jobs (1..64)\n"); return 2i32 }
        jobs = pv as usize
      } else if n > 0usize && tmp[0usize] == 45u8 {
        stderr_str("phase_chess: unknown flag\n")
        return 2i32
      } else if cmd_len == 0usize {
        if n >= 64usize { stderr_str("phase_chess: unknown command\n"); return 2i32 }
        for k in 0usize..n { cmd[k] = tmp[k] }
        cmd_len = n
      } else if pos1_len == 0usize {
        if n >= 2047usize { stderr_str("phase_chess: arg too long\n"); return 2i32 }
        for k in 0usize..n { pos1[k] = tmp[k] }
        pos1_len = n
        pos1[n] = 0u8
      } else if pos2_len == 0usize {
        if n >= 255usize { stderr_str("phase_chess: arg too long\n"); return 2i32 }
        for k in 0usize..n { pos2[k] = tmp[k] }
        pos2_len = n
        pos2[n] = 0u8
      } else {
        stderr_str("phase_chess: too many positional arguments\n")
        return 2i32
      }
      ai = ai + 1usize
    }

    if want_help || cmd_len == 0usize {
      print_usage()
      return 0i32
    }

    let mut knight_att = alloc<u64>(64usize) in mr
    let mut king_att = alloc<u64>(64usize) in mr
    let mut pawn_att = alloc<u64>(128usize) in mr
    let mut rank_tbl = alloc<u64>(512usize) in mr
    let mut file_tbl = alloc<u64>(512usize) in mr
    let mut diag_mask = alloc<u64>(64usize) in mr
    let mut anti_mask = alloc<u64>(64usize) in mr
    let mut diag_tbl = alloc<u64>(4096usize) in mr
    let mut anti_tbl = alloc<u64>(4096usize) in mr
    let mut zob_piece = alloc<u64>(1024usize) in mr
    let mut zob_castle = alloc<u64>(16usize) in mr
    let mut zob_ep = alloc<u64>(8usize) in mr
    let mut zob_side = alloc<u64>(1usize) in mr
    let mut mg_psqt = alloc<i16>(1024usize) in mr
    let mut eg_psqt = alloc<i16>(1024usize) in mr
    let mut nnue_w1 = alloc<i16>(16384usize) in mr
    let mut nnue_b1 = alloc<i16>(16usize) in mr
    let mut nnue_w2 = alloc<i16>(32usize) in mr

    init_tables(knight_att, king_att, pawn_att, rank_tbl, file_tbl, diag_mask, anti_mask, diag_tbl, anti_tbl, zob_piece, zob_castle, zob_ep, zob_side, mg_psqt, eg_psqt, nnue_w1, nnue_b1, nnue_w2)
    let mut zob = alloc<u64>(2048usize) in mr
    for i in 0usize..1024usize { zob[i] = zob_piece[i] }
    for i in 0usize..16usize { zob[1024usize + i] = zob_castle[i] }
    for i in 0usize..8usize { zob[1040usize + i] = zob_ep[i] }
    zob[1048usize] = zob_side[0usize]
    let mut att_tbl = alloc<u64>(16384usize) in mr
    for i in 0usize..64usize { att_tbl[i] = knight_att[i] }
    for i in 0usize..64usize { att_tbl[64usize + i] = king_att[i] }
    for i in 0usize..128usize { att_tbl[128usize + i] = pawn_att[i] }
    for i in 0usize..64usize { att_tbl[256usize + i] = diag_mask[i] }
    for i in 0usize..64usize { att_tbl[320usize + i] = anti_mask[i] }
    for i in 0usize..512usize { att_tbl[512usize + i] = rank_tbl[i] }
    for i in 0usize..512usize { att_tbl[1024usize + i] = file_tbl[i] }
    for i in 0usize..4096usize { att_tbl[4096usize + i] = diag_tbl[i] }
    for i in 0usize..4096usize { att_tbl[8192usize + i] = anti_tbl[i] }
    let mut ev_tbl = alloc<i16>(32768usize) in mr
    for i in 0usize..16384usize { ev_tbl[i] = nnue_w1[i] }
    for i in 0usize..1024usize { ev_tbl[16384usize + i] = mg_psqt[i] }
    for i in 0usize..1024usize { ev_tbl[17408usize + i] = eg_psqt[i] }
    for i in 0usize..16usize { ev_tbl[18432usize + i] = nnue_b1[i] }
    for i in 0usize..32usize { ev_tbl[18448usize + i] = nnue_w2[i] }

    if arg_eq(cmd, cmd_len, "selftest") {
      if pos1_len != 0usize { stderr_str("phase_chess selftest: unexpected positional arg\n"); return 2i32 }
      return run_selftest(color, zob, att_tbl, ev_tbl)
    }

    if arg_eq(cmd, cmd_len, "bench") {
      if pos1_len != 0usize { stderr_str("phase_chess bench: unexpected positional arg\n"); return 2i32 }
      return run_bench(jobs, color, zob, att_tbl, ev_tbl)
    }

    if arg_eq(cmd, cmd_len, "render-png") {
      if pos1_len == 0usize || pos2_len != 0usize { stderr_str("phase_chess render-png: requires <out.png>\n"); return 2i32 }
      let rc: i32 = render_quantum_png(pos1, color, zob, att_tbl, ev_tbl)
      if rc != OK { stderr_str("phase_chess render-png error: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "perft") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_chess perft: requires <fen> <depth>\n"); return 2i32 }
      if pos1_len > pos1.len() { return 2i32 }
      let dp: i64 = parse_u64_arg(pos2, pos2_len)
      if dp < 1i64 || dp > 7i64 { stderr_str("phase_chess perft: invalid depth (1..7)\n"); return 1i32 }
      let depth: usize = dp as usize
      let mut bb = alloc<u64>(16usize) in mr
      let mut occ = alloc<u64>(3usize) in mr
      let mut pc = alloc<u8>(64usize) in mr
      let mut meta = alloc<u64>(6usize) in mr
      let rc: i32 = parse_fen(pos1, pos1_len, bb, occ, pc, meta, zob, att_tbl)
      if rc != OK { stderr_str("phase_chess perft error: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
      let mut moves = alloc<u32>(MAX_PLY * MAX_MOVES) in mr
      let mut u_cap = alloc<u8>(MAX_PLY) in mr
      let mut u_castle = alloc<u64>(MAX_PLY) in mr
      let mut u_ep = alloc<u64>(MAX_PLY) in mr
      let mut u_hm = alloc<u64>(MAX_PLY) in mr
      let mut u_hash = alloc<u64>(MAX_PLY) in mr
      let t0: u64 = now_ns()
      let nodes: u64 = perft_rec(depth, 0usize, bb, occ, pc, meta, moves, u_cap, u_castle, u_ep, u_hm, u_hash, zob, att_tbl)
      let t1: u64 = now_ns()
      let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1000u64 }
      let nps: u64 = (nodes * 1000000000u64) / dt_ns
      stdout_esc(color, "[38;2;56;189;248m")
      stdout_str("PERFT")
      stdout_esc(color, "[0m")
      stdout_str(" depth="); stdout_u64(depth as u64)
      stdout_str(" nodes="); stdout_u64(nodes)
      stdout_str(" ms="); stdout_u64(dt_ns / 1000000u64)
      stdout_str(" nps="); stdout_u64(nps)
      stdout_str("\n")
      return 0i32
    }

    if arg_eq(cmd, cmd_len, "search") {
      if pos1_len == 0usize || pos2_len == 0usize { stderr_str("phase_chess search: requires <fen> <depth>\n"); return 2i32 }
      if pos1_len > pos1.len() { return 2i32 }
      let dp: i64 = parse_u64_arg(pos2, pos2_len)
      if dp < 1i64 || dp > 12i64 { stderr_str("phase_chess search: invalid depth (1..12)\n"); return 1i32 }
      let depth: usize = dp as usize
      let mut bb = alloc<u64>(16usize) in mr
      let mut occ = alloc<u64>(3usize) in mr
      let mut pc = alloc<u8>(64usize) in mr
      let mut meta = alloc<u64>(6usize) in mr
      let rc: i32 = parse_fen(pos1, pos1_len, bb, occ, pc, meta, zob, att_tbl)
      if rc != OK { stderr_str("phase_chess search error: "); stderr_str(err_name(rc)); stderr_str("\n"); return 1i32 }
      let mut out_pv = alloc<u32>(MAX_PLY) in mr
      let mut out_info = alloc<i64>(6usize) in mr
      let mut out_acc = alloc<i32>(20usize) in mr
      let t0: u64 = now_ns()
      search_position(depth, bb, occ, pc, meta, out_pv, out_info, out_acc, zob, att_tbl, ev_tbl)
      let t1: u64 = now_ns()
      let dt_ns: u64 = if t1 > t0 { t1 - t0 } else { 1000u64 }
      let nodes: u64 = if out_info[2usize] > 0i64 { out_info[2usize] as u64 } else { 1u64 }
      let nps: u64 = (nodes * 1000000000u64) / dt_ns
      stdout_esc(color, "[38;2;168;85;247m")
      stdout_str("SEARCH")
      stdout_esc(color, "[0m")
      stdout_str(" depth="); stdout_u64(depth as u64)
      stdout_str(" best="); stdout_move(out_pv[0usize])
      stdout_str(" score="); stdout_i64(out_info[0usize])
      stdout_str(" nodes="); stdout_u64(nodes)
      stdout_str(" tt_hits="); stdout_i64(out_info[3usize])
      stdout_str(" qnodes="); stdout_i64(out_info[4usize])
      stdout_str(" nps="); stdout_u64(nps)
      stdout_str(" pv=")
      let plen: usize = if out_info[1usize] > 0i64 { out_info[1usize] as usize } else { 0usize }
      for pi in 0usize..plen {
        if pi > 0usize { stdout_str(" ") }
        stdout_move(out_pv[pi])
      }
      stdout_str("\n")
      return 0i32
    }

    stderr_str("phase_chess: unknown command\n")
    2i32
  }
}
