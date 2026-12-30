// std/core/guard_gone.ph: "Gone" checker on Micro-MIR text.
// Detects E_USE_AFTER_MOVE, E_USE_AFTER_FREE, and E_REGION_ESCAPE using explicit
// `mark moved`, `mark spent`, `mark closed`, `mark twice`, `mark twice_open`, `drop`,
// `region_enter`, and `region_exit` steps along the function's CFG.
// Zero unsafe, zero extern "C", zero raw pointers.

use std::core::guard::{
  FC_USE_AFTER_MOVE, FC_USE_AFTER_FREE, FC_REGION_ESCAPE,
  G_MAX_BLOCKS, G_MAX_VALS, G_MAX_REGS,
  g_is_ws, g_skip_ws, g_trim_end, g_starts_with, g_eq_str,
  g_find_byte, g_find_str,
  g_parse_uint_at, g_parse_reg_id, g_parse_src_line, g_parse_src_name,
  g_collect_vals, g_collect_blocks, g_word_end, g_ty_is_ref, g_record_finding
}

const ST_ALIVE: u8 = 0u8
const ST_MOVED: u8 = 1u8
const ST_FREED: u8 = 2u8

fn gg_report(
  f_code: &mut [i32], f_line: &mut [usize], f_hash: &mut [i64], f_cnt: &mut [usize],
  src: &[u8], ls: usize, le: usize, mir_line: usize,
  code: i32, fb_off: usize, fb_end: usize, fix: str
) {
  let ln: usize = g_parse_src_line(src, ls, le, mir_line)
  let mut nb: [usize; 2] = [0usize, 0usize]
  if g_parse_src_name(src, ls, le, &mut nb) {
    g_record_finding(f_code, f_line, f_hash, f_cnt, code, ln, src, nb[0usize], nb[1usize], 1i32, fix)
  } else {
    g_record_finding(f_code, f_line, f_hash, f_cnt, code, ln, src, fb_off, fb_end, 1i32, fix)
  }
}

// Check whether value `v` (or its root owner) is moved, freed, or belongs to a closed region.
fn gg_check_use(
  val_id: i64,
  v_state: &[u8], v_root: &[i64], v_reg: &[i64], reg_closed: &[u8],
  f_code: &mut [i32], f_line: &mut [usize], f_hash: &mut [i64], f_cnt: &mut [usize],
  src: &[u8], ls: usize, le: usize, mir_line: usize,
  fn_name_o: usize, fn_name_e: usize,
  out_err: &mut [usize]
) -> bool {
  if val_id < 0i64 || (val_id as usize) >= G_MAX_VALS { return false }
  let vu: usize = val_id as usize
  let rid: i64 = v_reg[vu]
  if rid >= 0i64 && (rid as usize) < G_MAX_REGS && reg_closed[rid as usize] == 1u8 {
    gg_report(f_code, f_line, f_hash, f_cnt, src, ls, le, mir_line, FC_REGION_ESCAPE, fn_name_o, fn_name_e, "allocate in an outer region or return owned data before closing the region")
    out_err[0usize] = out_err[0usize] + 1usize
    return true
  }
  let mut cur: i64 = val_id
  let mut depth: usize = 0usize
  while cur >= 0i64 && (cur as usize) < G_MAX_VALS && depth < 16usize {
    let cu: usize = cur as usize
    let crid: i64 = v_reg[cu]
    if crid >= 0i64 && (crid as usize) < G_MAX_REGS && reg_closed[crid as usize] == 1u8 {
      gg_report(f_code, f_line, f_hash, f_cnt, src, ls, le, mir_line, FC_REGION_ESCAPE, fn_name_o, fn_name_e, "allocate in an outer region or return owned data before closing the region")
      out_err[0usize] = out_err[0usize] + 1usize
      return true
    }
    let st: u8 = v_state[cu]
    if st == ST_FREED {
      gg_report(f_code, f_line, f_hash, f_cnt, src, ls, le, mir_line, FC_USE_AFTER_FREE, fn_name_o, fn_name_e, "stop using this value after it was freed or dropped")
      out_err[0usize] = out_err[0usize] + 1usize
      return true
    }
    if st == ST_MOVED {
      gg_report(f_code, f_line, f_hash, f_cnt, src, ls, le, mir_line, FC_USE_AFTER_MOVE, fn_name_o, fn_name_e, "clone or borrow the value instead of moving it before its last use")
      out_err[0usize] = out_err[0usize] + 1usize
      return true
    }
    let nxt: i64 = v_root[cu]
    if nxt == cur { break }
    cur = nxt
    depth = depth + 1usize
  }
  false
}

// Main entry point: run "Gone" across all functions in MIR text.
// Uses per-block forward state snapshots joined conservatively across CFG predecessors.
pub fn guard_gone_check(
  src: &[u8],
  line_off: &[usize], line_end: &[usize], n_lines: usize,
  f_code: &mut [i32], f_line: &mut [usize], f_hash: &mut [i64], f_cnt: &mut [usize]
) -> usize {
  region r {
    let mut err_cnt: &mut [usize] = alloc<usize>(1usize) in r
    err_cnt[0usize] = 0usize

    let mut v_state: &mut [u8] = alloc<u8>(G_MAX_VALS) in r
    let mut v_root: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut v_reg: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut v_is_ref: &mut [u8] = alloc<u8>(G_MAX_VALS) in r
    let mut v_parent_slot: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut v_parent_fh: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut reg_closed: &mut [u8] = alloc<u8>(G_MAX_REGS) in r
    let mut reg_active: &mut [u8] = alloc<u8>(G_MAX_REGS) in r

    // Field-level region/root map for `field_addr %slot, "field"` -> `store` -> later `field_addr`.
    let mut sf_slot: &mut [i64] = alloc<i64>(1024usize) in r
    let mut sf_fh: &mut [i64] = alloc<i64>(1024usize) in r
    let mut sf_reg: &mut [i64] = alloc<i64>(1024usize) in r
    let mut sf_root: &mut [i64] = alloc<i64>(1024usize) in r
    let mut sf_cnt: usize = 0usize

    // Pass 0: tiny 1-hop fn summaries for `fn_stores_p1_into_p0` (e.g. Box2__put(%self, %v)).
    let mut fn_no: &mut [usize] = alloc<usize>(256usize) in r
    let mut fn_nl: &mut [usize] = alloc<usize>(256usize) in r
    let mut fn_store_fh: &mut [i64] = alloc<i64>(256usize) in r // >=0 means stores param 1 into param 0.field
    let mut fn_store_cnt: usize = 0usize
    let mut s_i: usize = 0usize
    while s_i < n_lines {
      let s0: usize = g_skip_ws(src, line_off[s_i], line_end[s_i])
      let e0: usize = g_trim_end(src, s0, line_end[s_i])
      if !g_starts_with(src, s0, e0, "fn ") { s_i = s_i + 1usize; continue }
      let lp0: usize = g_find_byte(src, s0 + 3usize, e0, 40u8)
      let rp0: usize = g_find_str(src, lp0, e0, ") ->")
      let mut p0_id: i64 = -1i64
      let mut p1_id: i64 = -1i64
      if lp0 < rp0 {
        let pct0: usize = g_find_byte(src, lp0 + 1usize, rp0, 37u8)
        if pct0 < rp0 { p0_id = g_parse_uint_at(src, pct0 + 1usize, rp0) }
        let com0: usize = g_find_byte(src, lp0 + 1usize, rp0, 44u8)
        if com0 < rp0 {
          let pct1: usize = g_find_byte(src, com0 + 1usize, rp0, 37u8)
          if pct1 < rp0 { p1_id = g_parse_uint_at(src, pct1 + 1usize, rp0) }
        }
      }
      let mut fa_val: i64 = -1i64
      let mut fa_hash: i64 = -1i64
      let mut stored_fh: i64 = -1i64
      let mut k0: usize = s_i + 1usize
      while k0 < n_lines {
        let ind0: usize = g_skip_ws(src, line_off[k0], line_end[k0]) - line_off[k0]
        let ls0: usize = g_skip_ws(src, line_off[k0], line_end[k0])
        let le0: usize = g_trim_end(src, ls0, line_end[k0])
        if ind0 <= 2usize && g_eq_str(src, ls0, le0, "}") { break }
        let eq0: usize = g_find_str(src, ls0, le0, " = ")
        if eq0 < le0 && g_starts_with(src, eq0 + 3usize, le0, "field_addr ") {
          let mut fops: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
          if g_collect_vals(src, eq0 + 3usize, le0, &mut fops) >= 1usize && fops[0usize] == p0_id {
            fa_val = g_parse_uint_at(src, ls0 + 1usize, eq0)
            let q0: usize = g_find_byte(src, eq0 + 3usize, le0, 34u8)
            let q1: usize = if q0 < le0 { g_find_byte(src, q0 + 1usize, le0, 34u8) } else { le0 }
            let mut h: i64 = 5381i64
            let mut hi0: usize = q0 + 1usize
            while hi0 < q1 { h = h * 33i64 + (src[hi0] as i64); hi0 = hi0 + 1usize }
            fa_hash = h
          }
        } else if g_starts_with(src, ls0, le0, "store ") && fa_val >= 0i64 && p1_id >= 0i64 {
          let mut sops: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
          if g_collect_vals(src, ls0, le0, &mut sops) >= 2usize && sops[0usize] == fa_val && sops[1usize] == p1_id {
            stored_fh = fa_hash
          }
        }
        k0 = k0 + 1usize
      }
      if lp0 < e0 && stored_fh >= 0i64 && fn_store_cnt < 256usize {
        fn_no[fn_store_cnt] = s0 + 3usize
        fn_nl[fn_store_cnt] = lp0 - (s0 + 3usize)
        fn_store_fh[fn_store_cnt] = stored_fh
        fn_store_cnt = fn_store_cnt + 1usize
      }
      s_i = k0 + 1usize
    }

    // Sparse per-block exit state for moved/freed values (handles ALL G_MAX_VALS across ALL G_MAX_BLOCKS in tiny RAM!).
    let mut bb_reg_closed: &mut [u8] = alloc<u8>(G_MAX_BLOCKS * G_MAX_REGS) in r
    let mut sp_bb: &mut [i64] = alloc<i64>(16384usize) in r
    let mut sp_val: &mut [i64] = alloc<i64>(16384usize) in r
    let mut sp_st: &mut [u8] = alloc<u8>(16384usize) in r
    let mut sp_cnt: usize = 0usize
    let mut dirty_vals: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut dirty_cnt: usize = 0usize
    let mut bb_seen: &mut [u8] = alloc<u8>(G_MAX_BLOCKS) in r
    let mut bb_pred_a: &mut [i64] = alloc<i64>(G_MAX_BLOCKS) in r
    let mut bb_pred_b: &mut [i64] = alloc<i64>(G_MAX_BLOCKS) in r
    let mut bb_pred_c: &mut [i64] = alloc<i64>(G_MAX_BLOCKS) in r
    let mut bb_pred_n: &mut [usize] = alloc<usize>(G_MAX_BLOCKS) in r
    let mut v_const: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut last_copy_dst: i64 = -1i64
    let mut last_copy_src: i64 = -1i64

    let mut li: usize = 0usize
    while li < n_lines {
      let f_s: usize = g_skip_ws(src, line_off[li], line_end[li])
      let f_e: usize = g_trim_end(src, f_s, line_end[li])
      if !g_starts_with(src, f_s, f_e, "fn ") { li = li + 1usize; continue }
      let first: usize = li
      let lp_f: usize = g_find_byte(src, f_s + 3usize, f_e, 40u8)
      let fn_name_o: usize = f_s + 3usize
      let fn_name_e: usize = if lp_f < f_e { lp_f } else { f_e }

      let mut last_ln: usize = first + 1usize
      while last_ln < n_lines {
        let ind: usize = g_skip_ws(src, line_off[last_ln], line_end[last_ln]) - line_off[last_ln]
        let t_s: usize = g_skip_ws(src, line_off[last_ln], line_end[last_ln])
        let t_e: usize = g_trim_end(src, t_s, line_end[last_ln])
        if ind <= 2usize && g_eq_str(src, t_s, t_e, "}") { break }
        last_ln = last_ln + 1usize
      }
      let f_len: usize = last_ln - first

      // Reset per-function state.
      let mut z: usize = 0usize
      while z < G_MAX_VALS {
        v_state[z] = ST_ALIVE
        v_root[z] = -1i64
        v_reg[z] = -1i64
        v_is_ref[z] = 0u8
        v_parent_slot[z] = -1i64
        v_parent_fh[z] = -1i64
        v_const[z] = -1i64
        z = z + 1usize
      }
      sf_cnt = 0usize
      z = 0usize
      while z < G_MAX_REGS { reg_closed[z] = 0u8; reg_active[z] = 0u8; z = z + 1usize }
      z = 0usize
      while z < G_MAX_BLOCKS { bb_seen[z] = 0u8; bb_pred_a[z] = -1i64; bb_pred_b[z] = -1i64; bb_pred_c[z] = -1i64; bb_pred_n[z] = 0usize; z = z + 1usize }
      z = 0usize
      while z < G_MAX_BLOCKS * G_MAX_REGS { bb_reg_closed[z] = 0u8; z = z + 1usize }
      sp_cnt = 0usize
      dirty_cnt = 0usize
      last_copy_dst = -1i64
      last_copy_src = -1i64

      // Track whether function return type is a view (`&` or `&mut`) so returning local region view is caught.
      let ret_arrow: usize = g_find_str(src, f_s, f_e, ") ->")
      let returns_view: bool = ret_arrow < f_e && g_ty_is_ref(src, ret_arrow + 4usize, f_e)

      // Pre-scan CFG edges for simple predecessor region-close joins.
      let mut cur_bb: i64 = -1i64
      let mut j: usize = 1usize
      while j < f_len {
        let ls: usize = g_skip_ws(src, line_off[first + j], line_end[first + j])
        let le: usize = g_trim_end(src, ls, line_end[first + j])
        if g_starts_with(src, ls, le, "bb") && le > ls + 2usize && src[le - 1usize] == 58u8 {
          cur_bb = g_parse_uint_at(src, ls + 2usize, le - 1usize)
        } else if cur_bb >= 0i64 && (g_starts_with(src, ls, le, "goto ") || g_starts_with(src, ls, le, "branch ")) {
          let mut bbs: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
          let nb: usize = g_collect_blocks(src, ls, le, &mut bbs)
          let mut bi: usize = 0usize
          while bi < nb {
            let tg: i64 = bbs[bi]
            if tg >= 0i64 && (tg as usize) < G_MAX_BLOCKS {
              let tu: usize = tg as usize
              if bb_pred_n[tu] == 0usize { bb_pred_a[tu] = cur_bb; bb_pred_n[tu] = 1usize }
              else if bb_pred_n[tu] == 1usize { bb_pred_b[tu] = cur_bb; bb_pred_n[tu] = 2usize }
              else if bb_pred_n[tu] == 2usize { bb_pred_c[tu] = cur_bb; bb_pred_n[tu] = 3usize }
            }
            bi = bi + 1usize
          }
        }
        j = j + 1usize
      }

      // Walk instructions in a 2-pass forward fixpoint (pass 0 propagates regions/roots/fields
      // across loop back-edges; pass 1 emits diagnostics cleanly with zero duplicates).
      let mut f_has_back: bool = false
      let mut max_bb_seen: i64 = -1i64
      let mut bj: usize = 1usize
      while bj < f_len {
        let bls: usize = g_skip_ws(src, line_off[first + bj], line_end[first + bj])
        let ble: usize = g_trim_end(src, bls, line_end[first + bj])
        if g_starts_with(src, bls, ble, "bb") && ble > bls + 2usize && src[ble - 1usize] == 58u8 {
          let mb: i64 = g_parse_uint_at(src, bls + 2usize, ble - 1usize)
          if mb > max_bb_seen { max_bb_seen = mb }
        } else if g_starts_with(src, bls, ble, "goto ") || g_starts_with(src, bls, ble, "branch ") {
          let mut tbbs: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
          let tnb: usize = g_collect_blocks(src, bls, ble, &mut tbbs)
          let mut tbi: usize = 0usize
          while tbi < tnb {
            if tbbs[tbi] >= 0i64 && tbbs[tbi] <= max_bb_seen { f_has_back = true }
            tbi = tbi + 1usize
          }
        }
        bj = bj + 1usize
      }
      let n_passes: usize = if f_has_back { 2usize } else { 1usize }
      let mut pass_i: usize = 0usize
      while pass_i < n_passes {
      let emit_pass: bool = pass_i + 1usize == n_passes
      if pass_i > 0usize {
        let mut rz: usize = 0usize
        while rz < G_MAX_VALS { v_state[rz] = ST_ALIVE; rz = rz + 1usize }
        rz = 0usize
        while rz < G_MAX_REGS { reg_closed[rz] = 0u8; rz = rz + 1usize }
        rz = 0usize
        while rz < G_MAX_BLOCKS { bb_seen[rz] = 0u8; rz = rz + 1usize }
        rz = 0usize
        while rz < G_MAX_BLOCKS * G_MAX_REGS { bb_reg_closed[rz] = 0u8; rz = rz + 1usize }
        sp_cnt = 0usize
        dirty_cnt = 0usize
        last_copy_dst = -1i64
        last_copy_src = -1i64
      }
      cur_bb = -1i64
      j = 1usize
      while j < f_len {
        let ls: usize = g_skip_ws(src, line_off[first + j], line_end[first + j])
        let le: usize = g_trim_end(src, ls, line_end[first + j])
        if ls >= le { j = j + 1usize; continue }
        let mir_ln: usize = first + j + 1usize

        if g_starts_with(src, ls, le, "bb") && le > ls + 2usize && src[le - 1usize] == 58u8 {
          // Save previous block's closed regions AND sparse moved/freed values.
          if cur_bb >= 0i64 && (cur_bb as usize) < G_MAX_BLOCKS {
            let bu: usize = cur_bb as usize
            bb_seen[bu] = 1u8
            let mut rk: usize = 0usize
            while rk < G_MAX_REGS {
              bb_reg_closed[bu * G_MAX_REGS + rk] = reg_closed[rk]
              rk = rk + 1usize
            }
            let mut dk: usize = 0usize
            while dk < dirty_cnt {
              let dv_i: i64 = dirty_vals[dk]
              if dv_i >= 0i64 && (dv_i as usize) < G_MAX_VALS && v_state[dv_i as usize] != ST_ALIVE && sp_cnt < 16384usize {
                sp_bb[sp_cnt] = cur_bb
                sp_val[sp_cnt] = dv_i
                sp_st[sp_cnt] = v_state[dv_i as usize]
                sp_cnt = sp_cnt + 1usize
              }
              dk = dk + 1usize
            }
          }
          cur_bb = g_parse_uint_at(src, ls + 2usize, le - 1usize)
          // Reset state to clean entry first so unrelated prior blocks (like early-return blocks) NEVER leak!
          let mut rst_r: usize = 0usize
          while rst_r < G_MAX_REGS { reg_closed[rst_r] = 0u8; rst_r = rst_r + 1usize }
          let mut dk2: usize = 0usize
          while dk2 < dirty_cnt {
            let dv2: i64 = dirty_vals[dk2]
            if dv2 >= 0i64 && (dv2 as usize) < G_MAX_VALS { v_state[dv2 as usize] = ST_ALIVE }
            dk2 = dk2 + 1usize
          }
          dirty_cnt = 0usize
          last_copy_dst = -1i64
          last_copy_src = -1i64
          // Join closed regions and moved/freed state from seen predecessors ONLY.
          if cur_bb >= 0i64 && (cur_bb as usize) < G_MAX_BLOCKS {
            let cu: usize = cur_bb as usize
            if bb_pred_n[cu] >= 1usize {
              let pa: i64 = bb_pred_a[cu]
              let pb: i64 = bb_pred_b[cu]
              let pc: i64 = bb_pred_c[cu]
              let mut any_seen: bool = false
              if pa >= 0i64 && (pa as usize) < G_MAX_BLOCKS && bb_seen[pa as usize] == 1u8 { any_seen = true }
              if pb >= 0i64 && (pb as usize) < G_MAX_BLOCKS && bb_seen[pb as usize] == 1u8 { any_seen = true }
              if pc >= 0i64 && (pc as usize) < G_MAX_BLOCKS && bb_seen[pc as usize] == 1u8 { any_seen = true }
              if any_seen {
                let mut rk: usize = 0usize
                while rk < G_MAX_REGS {
                  let mut cl: u8 = 0u8
                  if pa >= 0i64 && (pa as usize) < G_MAX_BLOCKS && bb_seen[pa as usize] == 1u8 && bb_reg_closed[(pa as usize) * G_MAX_REGS + rk] == 1u8 { cl = 1u8 }
                  if pb >= 0i64 && (pb as usize) < G_MAX_BLOCKS && bb_seen[pb as usize] == 1u8 && bb_reg_closed[(pb as usize) * G_MAX_REGS + rk] == 1u8 { cl = 1u8 }
                  if pc >= 0i64 && (pc as usize) < G_MAX_BLOCKS && bb_seen[pc as usize] == 1u8 && bb_reg_closed[(pc as usize) * G_MAX_REGS + rk] == 1u8 { cl = 1u8 }
                  reg_closed[rk] = cl
                  rk = rk + 1usize
                }
                let mut si: usize = 0usize
                while si < sp_cnt {
                  let sb: i64 = sp_bb[si]
                  if sb == pa || sb == pb || sb == pc {
                    let sv_i: i64 = sp_val[si]
                    if sv_i >= 0i64 && (sv_i as usize) < G_MAX_VALS {
                      if sp_st[si] > v_state[sv_i as usize] {
                        v_state[sv_i as usize] = sp_st[si]
                        if dirty_cnt < G_MAX_VALS { dirty_vals[dirty_cnt] = sv_i; dirty_cnt = dirty_cnt + 1usize }
                      }
                    }
                  }
                  si = si + 1usize
                }
              }
            }
          }
          j = j + 1usize
          continue
        }

        let eq: usize = g_find_str(src, ls, le, " = ")
        let has_d: bool = src[ls] == 37u8 && eq < le
        let d_id: i64 = if has_d { g_parse_uint_at(src, ls + 1usize, eq) } else { -1i64 }
        let d_u: usize = if d_id >= 0i64 && (d_id as usize) < G_MAX_VALS { d_id as usize } else { G_MAX_VALS - 1usize }
        let ty_col: usize = if has_d { g_find_byte(src, ls, eq, 58u8) } else { eq }
        let ty_s: usize = if has_d && ty_col < eq { g_skip_ws(src, ty_col + 1usize, eq) } else { eq }
        let body_s: usize = if has_d { g_skip_ws(src, eq + 3usize, le) } else { ls }
        let we: usize = g_word_end(src, body_s, le)

        let mut ops: [i64; 16] = [-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64]
        let n_ops: usize = g_collect_vals(src, body_s, le, &mut ops)

        if g_eq_str(src, body_s, we, "const") {
          if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS && g_starts_with(src, body_s, le, "const int ") {
            let cv: i64 = g_parse_uint_at(src, body_s + 10usize, le)
            if cv >= 0i64 { v_const[d_u] = cv }
          }
        } else if g_eq_str(src, body_s, we, "region_enter") {
          let rp: usize = g_skip_ws(src, we, le)
          let rid: i64 = g_parse_reg_id(src, rp, le)
          if rid >= 0i64 && (rid as usize) < G_MAX_REGS {
            reg_active[rid as usize] = 1u8
            reg_closed[rid as usize] = 0u8
          }
        } else if g_eq_str(src, body_s, we, "region_exit") {
          let rp: usize = g_skip_ws(src, we, le)
          let rid: i64 = g_parse_reg_id(src, rp, le)
          if rid >= 0i64 && (rid as usize) < G_MAX_REGS {
            reg_closed[rid as usize] = 1u8
          }
        } else if g_eq_str(src, body_s, we, "region_alloc") {
          if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS {
            let rp: usize = g_skip_ws(src, we, le)
            let rid: i64 = g_parse_reg_id(src, rp, le)
            if rid >= 0i64 && (rid as usize) < G_MAX_REGS {
              v_reg[d_u] = rid
            }
            v_is_ref[d_u] = 1u8
            v_state[d_u] = ST_ALIVE
          }
        } else if g_eq_str(src, body_s, we, "mark") {
          if g_starts_with(src, body_s, le, "mark moved ") && n_ops >= 1usize {
            let mv: i64 = ops[0usize]
            // Only mark whole value moved when no `.field` path suffix is present.
            let has_path: bool = g_find_str(src, body_s + 11usize, le, " .") < le
            if !has_path && mv >= 0i64 && (mv as usize) < G_MAX_VALS {
              v_state[mv as usize] = ST_MOVED
              if dirty_cnt < G_MAX_VALS { dirty_vals[dirty_cnt] = mv; dirty_cnt = dirty_cnt + 1usize }
              // Ownership transfer via `copy`: views derived from `mv` follow the new owner `last_copy_dst`.
              if last_copy_src == mv && last_copy_dst >= 0i64 && (last_copy_dst as usize) < G_MAX_VALS {
                let mut wk: usize = 0usize
                while wk < G_MAX_VALS {
                  if v_root[wk] == mv { v_root[wk] = last_copy_dst }
                  wk = wk + 1usize
                }
              }
            }
          } else if g_starts_with(src, body_s, le, "mark spent ") && n_ops >= 1usize {
            let sv: i64 = ops[0usize]
            if sv >= 0i64 && (sv as usize) < G_MAX_VALS {
              v_state[sv as usize] = ST_FREED
              if dirty_cnt < G_MAX_VALS { dirty_vals[dirty_cnt] = sv; dirty_cnt = dirty_cnt + 1usize }
            }
          } else if (g_starts_with(src, body_s, le, "mark twice ") || g_starts_with(src, body_s, le, "mark twice_open ")) && n_ops >= 1usize {
            if emit_pass {
              gg_report(f_code, f_line, f_hash, f_cnt, src, ls, le, mir_ln, FC_USE_AFTER_FREE, fn_name_o, fn_name_e, "move or clone the value instead of copying an owning value out from behind a view")
              err_cnt[0usize] = err_cnt[0usize] + 1usize
            }
          } else if g_starts_with(src, body_s, le, "mark closed ") && n_ops >= 1usize {
            let rv_c: i64 = ops[0usize]
            if rv_c >= 0i64 && (rv_c as usize) < G_MAX_VALS {
              let real_rid: i64 = v_const[rv_c as usize]
              if real_rid >= 0i64 && (real_rid as usize) < G_MAX_REGS {
                reg_closed[real_rid as usize] = 1u8
              }
            }
          }
        } else if g_eq_str(src, body_s, we, "drop") {
          if n_ops >= 1usize {
            let dv: i64 = ops[0usize]
            let has_path: bool = g_find_str(src, we, le, " .") < le
            // PR 338 FreeBehind hint: `drop %x` immediately followed by `index_set %x, ...` or `store %x, ...`
            // frees the OLD overwritten element/value inside `%x`, NOT the container `%x` itself!
            let mut is_free_behind: bool = false
            if j + 1usize < f_len {
              let ns: usize = g_skip_ws(src, line_off[first + j + 1usize], line_end[first + j + 1usize])
              let ne: usize = g_trim_end(src, ns, line_end[first + j + 1usize])
              if g_starts_with(src, ns, ne, "index_set ") || g_starts_with(src, ns, ne, "store ") {
                let mut nops: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
                if g_collect_vals(src, ns, ne, &mut nops) >= 1usize && nops[0usize] == dv {
                  is_free_behind = true
                }
              }
            }
            if !has_path && !is_free_behind && dv >= 0i64 && (dv as usize) < G_MAX_VALS {
              // Note: only report double-free if explicitly spent before; scope-end drop after move is normal.
              if emit_pass && v_state[dv as usize] == ST_FREED {
                gg_report(f_code, f_line, f_hash, f_cnt, src, ls, le, mir_ln, FC_USE_AFTER_FREE, fn_name_o, fn_name_e, "remove the extra drop so the value is freed only once")
                err_cnt[0usize] = err_cnt[0usize] + 1usize
              }
              v_state[dv as usize] = ST_FREED
              if dirty_cnt < G_MAX_VALS { dirty_vals[dirty_cnt] = dv; dirty_cnt = dirty_cnt + 1usize }
            }
          }
        } else if g_eq_str(src, body_s, we, "store") {
          if n_ops >= 2usize {
            let dst_p: i64 = ops[0usize]
            let src_v: i64 = ops[1usize]
            if emit_pass {
              let _u: bool = gg_check_use(src_v, v_state, v_root, v_reg, reg_closed, f_code, f_line, f_hash, f_cnt, src, ls, le, mir_ln, fn_name_o, fn_name_e, err_cnt)
            }
            if dst_p >= 0i64 && (dst_p as usize) < G_MAX_VALS {
              let du: usize = dst_p as usize
              // Re-storing into a slot re-initializes it and inherits source's region & root owner.
              v_state[du] = ST_ALIVE
              if src_v >= 0i64 && (src_v as usize) < G_MAX_VALS {
                let su: usize = src_v as usize
                if v_reg[su] >= 0i64 && (v_reg[du] < 0i64 || pass_i == 0usize || v_reg[su] > v_reg[du]) { v_reg[du] = v_reg[su] }
                if v_root[su] >= 0i64 { v_root[du] = v_root[su] }
                if v_is_ref[su] == 1u8 { v_is_ref[du] = 1u8 }
                // Propagate into (parent_slot, field_hash) map if storing through `field_addr`.
                if v_parent_slot[du] >= 0i64 && (v_reg[su] >= 0i64 || v_root[su] >= 0i64) {
                  let psl: i64 = v_parent_slot[du]
                  let pfh: i64 = v_parent_fh[du]
                  let mut fk: usize = 0usize
                  let mut found_fk: bool = false
                  while fk < sf_cnt {
                    if sf_slot[fk] == psl && sf_fh[fk] == pfh {
                      if v_reg[su] >= 0i64 { sf_reg[fk] = v_reg[su] }
                      if v_root[su] >= 0i64 { sf_root[fk] = v_root[su] }
                      found_fk = true
                      break
                    }
                    fk = fk + 1usize
                  }
                  if !found_fk && sf_cnt < 1024usize {
                    sf_slot[sf_cnt] = psl
                    sf_fh[sf_cnt] = pfh
                    sf_reg[sf_cnt] = v_reg[su]
                    sf_root[sf_cnt] = v_root[su]
                    sf_cnt = sf_cnt + 1usize
                  }
                }
              }
            }
          }
        } else if g_eq_str(src, body_s, we, "return") {
          if n_ops >= 1usize {
            let rv: i64 = ops[0usize]
            if emit_pass && rv >= 0i64 && (rv as usize) < G_MAX_VALS {
              let rvu: usize = rv as usize
              let rrid: i64 = v_reg[rvu]
              if returns_view && rrid >= 0i64 && (rrid as usize) < G_MAX_REGS && reg_active[rrid as usize] == 1u8 {
                gg_report(f_code, f_line, f_hash, f_cnt, src, ls, le, mir_ln, FC_REGION_ESCAPE, fn_name_o, fn_name_e, "return owned data or pass the caller's region instead of returning a view into a local region")
                err_cnt[0usize] = err_cnt[0usize] + 1usize
              } else {
                let _u: bool = gg_check_use(rv, v_state, v_root, v_reg, reg_closed, f_code, f_line, f_hash, f_cnt, src, ls, le, mir_ln, fn_name_o, fn_name_e, err_cnt)
              }
            }
          }
        } else {
          // Check uses for load, field_get/addr, index_get/set/addr, slice_view, call, par_for, intrinsic, copy, cast, phi, select, make_agg.
          let mut skip_check: bool = g_eq_str(src, body_s, we, "const") || g_eq_str(src, body_s, we, "slot_alloc") || g_eq_str(src, body_s, we, "goto") || g_eq_str(src, body_s, we, "branch") || g_eq_str(src, body_s, we, "assert") || g_eq_str(src, body_s, we, "assume_fact") || g_eq_str(src, body_s, we, "trap") || g_eq_str(src, body_s, we, "unreachable")
          if emit_pass && !skip_check {
            // Note: `copy %x` followed by `mark moved %x` is the move itself, valid at this instruction.
            let mut ai: usize = 0usize
            while ai < n_ops {
              let _u: bool = gg_check_use(ops[ai], v_state, v_root, v_reg, reg_closed, f_code, f_line, f_hash, f_cnt, src, ls, le, mir_ln, fn_name_o, fn_name_e, err_cnt)
              ai = ai + 1usize
            }
          }
          // `index_set %arr, %idx, %val` propagates val's region/root provenance into container `%arr`.
          if g_eq_str(src, body_s, we, "index_set") && n_ops >= 3usize {
            let arr_v: i64 = ops[0usize]
            let elm_v: i64 = ops[2usize]
            if arr_v >= 0i64 && elm_v >= 0i64 && (arr_v as usize) < G_MAX_VALS && (elm_v as usize) < G_MAX_VALS {
              if v_reg[elm_v as usize] >= 0i64 { v_reg[arr_v as usize] = v_reg[elm_v as usize] }
              if v_root[elm_v as usize] >= 0i64 { v_root[arr_v as usize] = v_root[elm_v as usize] }
            }
          }
          // 1-hop `call` summary: if callee stores arg 1 into arg 0's field, propagate arg 1's region/root!
          if g_eq_str(src, body_s, we, "call") && n_ops >= 2usize {
            let lp_c: usize = g_find_byte(src, body_s + 5usize, le, 40u8)
            if lp_c < le {
              let mut sk: usize = 0usize
              while sk < fn_store_cnt {
                let mut eq_fn: bool = (lp_c - (body_s + 5usize)) == fn_nl[sk]
                if eq_fn {
                  let mut qk: usize = 0usize
                  while qk < fn_nl[sk] {
                    if src[body_s + 5usize + qk] != src[fn_no[sk] + qk] { eq_fn = false; break }
                    qk = qk + 1usize
                  }
                }
                if eq_fn {
                  let p0_arg: i64 = ops[0usize]
                  let p1_arg: i64 = ops[1usize]
                  if p0_arg >= 0i64 && p1_arg >= 0i64 && (p1_arg as usize) < G_MAX_VALS && sf_cnt < 1024usize {
                    let pu1: usize = p1_arg as usize
                    if v_reg[pu1] >= 0i64 || v_root[pu1] >= 0i64 {
                      sf_slot[sf_cnt] = p0_arg
                      sf_fh[sf_cnt] = fn_store_fh[sk]
                      sf_reg[sf_cnt] = v_reg[pu1]
                      sf_root[sf_cnt] = v_root[pu1]
                      sf_cnt = sf_cnt + 1usize
                    }
                  }
                  break
                }
                sk = sk + 1usize
              }
            }
          }
          // Track `copy %src` for moved-owner view re-rooting.
          if has_d && g_eq_str(src, body_s, we, "copy") && n_ops >= 1usize {
            last_copy_dst = d_id
            last_copy_src = ops[0usize]
          }
          // Propagate region ID and root owner to destination value when result holds a view/ref/str/raw-ptr!
          if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS {
            v_state[d_u] = ST_ALIVE
            let dst_is_ref: bool = g_ty_is_ref(src, ty_s, eq)
            let dst_is_str: bool = g_eq_str(src, ty_s, g_trim_end(src, ty_s, eq), "str")
            let dst_is_ptr: bool = g_find_byte(src, ty_s, eq, 42u8) < eq
            let dst_holds_ref: bool = dst_is_ref || dst_is_ptr || dst_is_str
            if dst_is_ref || dst_is_str { v_is_ref[d_u] = 1u8 }
            let mut is_view_op: bool = g_eq_str(src, body_s, we, "field_addr") || g_eq_str(src, body_s, we, "index_addr") || g_eq_str(src, body_s, we, "slice_view") || g_eq_str(src, body_s, we, "cast") || g_eq_str(src, body_s, we, "copy") || g_eq_str(src, body_s, we, "phi") || g_eq_str(src, body_s, we, "select") || g_eq_str(src, body_s, we, "load") || g_eq_str(src, body_s, we, "field_get") || g_eq_str(src, body_s, we, "index_get") || g_eq_str(src, body_s, we, "make_agg") || g_eq_str(src, body_s, we, "call") || g_starts_with(src, body_s, le, "intrinsic \"subslice")
            let is_struct_dst: bool = g_find_str(src, ty_s, eq, "struct ") < eq
            let is_arr_dst: bool = g_find_byte(src, ty_s, eq, 91u8) < eq
            if is_view_op && n_ops >= 1usize && (dst_holds_ref || is_struct_dst || is_arr_dst || g_eq_str(src, body_s, we, "field_addr") || g_eq_str(src, body_s, we, "index_addr") || g_eq_str(src, body_s, we, "slice_view") || g_starts_with(src, body_s, le, "intrinsic \"subslice")) {
              if g_eq_str(src, body_s, we, "phi") || g_eq_str(src, body_s, we, "select") {
                // Join region across all incoming phi/select arms: if any arm points into a region, propagate it.
                let mut pk: usize = 0usize
                while pk < n_ops {
                  let pv: i64 = ops[pk]
                  if pv >= 0i64 && (pv as usize) < G_MAX_VALS {
                    let p_rid: i64 = v_reg[pv as usize]
                    if p_rid >= 0i64 && (p_rid as usize) < G_MAX_REGS {
                      if v_reg[d_u] < 0i64 || reg_closed[p_rid as usize] == 1u8 {
                        v_reg[d_u] = p_rid
                      }
                    }
                    if v_root[pv as usize] >= 0i64 { v_root[d_u] = v_root[pv as usize] }
                  }
                  pk = pk + 1usize
                }
              } else if g_eq_str(src, body_s, we, "call") {
                // Propagate region/root from ref/slice/str arguments ONLY when call returns a view/str/ref/ptr
                // (never poison an owned struct return like `split_lines(&bytes) -> struct StrList`!).
                if dst_holds_ref {
                  let mut ck: usize = 0usize
                  while ck < n_ops {
                    let cv_op: i64 = ops[ck]
                    if cv_op >= 0i64 && (cv_op as usize) < G_MAX_VALS {
                      let cu_op: usize = cv_op as usize
                      if v_reg[cu_op] >= 0i64 && (v_reg[d_u] < 0i64 || reg_closed[v_reg[cu_op] as usize] == 1u8) {
                        v_reg[d_u] = v_reg[cu_op]
                      }
                      if v_is_ref[cu_op] == 1u8 && v_root[cu_op] >= 0i64 {
                        v_root[d_u] = v_root[cu_op]
                      }
                    }
                    ck = ck + 1usize
                  }
                }
              } else {
                let b0: i64 = ops[0usize]
                if b0 >= 0i64 && (b0 as usize) < G_MAX_VALS {
                  let bu: usize = b0 as usize
                  if v_reg[bu] >= 0i64 { v_reg[d_u] = v_reg[bu] }
                  if v_root[bu] >= 0i64 && (g_eq_str(src, body_s, we, "load") || g_eq_str(src, body_s, we, "copy") || g_eq_str(src, body_s, we, "field_get") || g_eq_str(src, body_s, we, "index_get")) {
                    v_root[d_u] = v_root[bu]
                  }
                  if g_eq_str(src, body_s, we, "field_addr") {
                    let q0: usize = g_find_byte(src, body_s, le, 34u8)
                    let q1: usize = if q0 < le { g_find_byte(src, q0 + 1usize, le, 34u8) } else { le }
                    let mut fh: i64 = 5381i64
                    let mut hi0: usize = q0 + 1usize
                    while hi0 < q1 { fh = fh * 33i64 + (src[hi0] as i64); hi0 = hi0 + 1usize }
                    v_parent_slot[d_u] = b0
                    v_parent_fh[d_u] = fh
                    let mut fk: usize = 0usize
                    while fk < sf_cnt {
                      if sf_slot[fk] == b0 && sf_fh[fk] == fh {
                        if sf_reg[fk] >= 0i64 { v_reg[d_u] = sf_reg[fk] }
                        if sf_root[fk] >= 0i64 { v_root[d_u] = sf_root[fk] }
                        break
                      }
                      fk = fk + 1usize
                    }
                  }
                  if g_eq_str(src, body_s, we, "field_addr") || g_eq_str(src, body_s, we, "index_addr") || g_eq_str(src, body_s, we, "slice_view") || g_starts_with(src, body_s, le, "intrinsic \"subslice") || (g_eq_str(src, body_s, we, "cast") && dst_is_ref) {
                    if v_root[d_u] < 0i64 { v_root[d_u] = b0 }
                  }
                }
              }
            }
          }
        }
        j = j + 1usize
      }
      pass_i = pass_i + 1usize
      }
      li = last_ln + 1usize
    }
    err_cnt[0usize]
  }
}
