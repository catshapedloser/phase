// std/core/guard_writer.ph: "One writer" aliasing checker on Micro-MIR text.
// Implements CFG-aware backward liveness, interval & symbolic slice overlap algebra,
// single-hop constant call-arg propagation, raw C pointer exemption, and owner-write detection.
// Zero unsafe, zero extern "C", zero raw pointers.

use std::core::guard::{
  G_APART, G_MAYBE, G_SURE,
  FC_BORROW_ALIAS, FC_NOT_SURE,
  PK_FIELD, PK_INDEX, PK_RANGE,
  G_MAX_BLOCKS, G_MAX_VALS, G_MAX_VIEWS, G_MAX_PATH_WORDS, G_VIEWS_PER_VAL,
  g_is_ws, g_is_digit, g_skip_ws, g_trim_end, g_starts_with, g_eq_str, g_eq_range,
  g_find_byte, g_find_str, g_contains_str, g_hash_range,
  g_parse_uint_at, g_parse_signed_at, g_parse_src_line, g_parse_src_name, g_parse_fact,
  g_collect_vals, g_collect_blocks, g_word_end,
  g_ty_holds_view, g_ty_is_tensor,
  g_path_clone_extend, g_paths_overlap, g_is_ancestor, g_record_finding
}

fn gw_add_view(cv: &mut [i64], val_id: usize, view_id: i64) {
  if val_id >= G_MAX_VALS { return }
  let base: usize = val_id * G_VIEWS_PER_VAL
  let mut i: usize = 0usize
  while i < G_VIEWS_PER_VAL && base + i < cv.len {
    if cv[base + i] == view_id { return }
    if cv[base + i] < 0i64 { cv[base + i] = view_id; return }
    i = i + 1usize
  }
}

fn gw_clear_views(cv: &mut [i64], val_id: usize) {
  if val_id >= G_MAX_VALS { return }
  let base: usize = val_id * G_VIEWS_PER_VAL
  let mut i: usize = 0usize
  while i < G_VIEWS_PER_VAL && base + i < cv.len {
    cv[base + i] = -1i64
    i = i + 1usize
  }
}

fn gw_touch(
  vpar: &[i64], vlast: &mut [i64], vlastw: &mut [i64],
  v: i64, t: i64, is_write: bool
) {
  let mut x: i64 = v
  let mut steps: usize = 0usize
  while x >= 0i64 && (x as usize) < vpar.len && steps < 256usize {
    let xu: usize = x as usize
    if t > vlast[xu] { vlast[xu] = t }
    if is_write && t > vlastw[xu] { vlastw[xu] = t }
    x = vpar[xu]
    steps = steps + 1usize
  }
}

fn gw_find_fn(
  src: &[u8], fn_no: &[usize], fn_nl: &[usize], fn_cnt: usize,
  q_off: usize, q_end: usize
) -> i32 {
  let mut k: usize = 0usize
  while k < fn_cnt {
    if g_eq_range(src, q_off, q_end, fn_no[k], fn_no[k] + fn_nl[k]) {
      return k as i32
    }
    k = k + 1usize
  }
  -1i32
}

// Record a finding with source name if available from `@line:col name`, else fallback name.
fn gw_report(
  f_code: &mut [i32], f_line: &mut [usize], f_hash: &mut [i64], f_cnt: &mut [usize],
  src: &[u8], ls: usize, le: usize, mir_line: usize,
  code: i32, sure: i32, fb_off: usize, fb_end: usize, fix: str
) {
  let ln: usize = g_parse_src_line(src, ls, le, mir_line)
  let mut nb: [usize; 2] = [0usize, 0usize]
  if g_parse_src_name(src, ls, le, &mut nb) {
    g_record_finding(f_code, f_line, f_hash, f_cnt, code, ln, src, nb[0usize], nb[1usize], sure, fix)
  } else {
    g_record_finding(f_code, f_line, f_hash, f_cnt, code, ln, src, fb_off, fb_end, sure, fix)
  }
}

// Main entry point: run "One writer" across all functions in MIR text.
// Returns count of sure E_BORROW_ALIAS errors emitted.
pub fn guard_writer_check(
  src: &[u8],
  line_off: &[usize], line_end: &[usize], n_lines: usize,
  f_code: &mut [i32], f_line: &mut [usize], f_hash: &mut [i64], f_cnt: &mut [usize],
  out_sure: &mut [usize], out_not_sure: &mut [usize]
) -> usize {
  region r {
    // Pass 1: collect structs holding views, function param modes (r/w), and 1-hop constant args.
    let mut sv_off: &mut [usize] = alloc<usize>(256usize) in r
    let mut sv_len: &mut [usize] = alloc<usize>(256usize) in r
    let mut sv_cnt: usize = 0usize

    let mut fn_no: &mut [usize] = alloc<usize>(256usize) in r
    let mut fn_nl: &mut [usize] = alloc<usize>(256usize) in r
    let mut fn_modes: &mut [u8] = alloc<u8>(256usize * 16usize) in r // 0=r, 1=w
    let mut fn_nparams: &mut [usize] = alloc<usize>(256usize) in r
    let mut fn_ret_param: &mut [i32] = alloc<i32>(256usize) in r // -1=unknown/all, >=0=returns only this param
    // 1-hop field summary for param 0 when a callee ONLY accesses one field of an inout struct (e.g. emit(%p) -> p.out).
    let mut fn_p0_only_fh: &mut [i64] = alloc<i64>(256usize) in r // >=0 means param 0 only accesses this single field hash
    let mut fn_cnt: usize = 0usize
    let mut rpi: usize = 0usize
    while rpi < 256usize { fn_ret_param[rpi] = -1i32; fn_p0_only_fh[rpi] = -1i64; rpi = rpi + 1usize }

    // 1-hop constant integer argument summaries: for each (fn_id, param_idx), track unique constant value.
    let mut carg_state: &mut [u8] = alloc<u8>(256usize * 16usize) in r // 0=none, 1=const, 2=varies
    let mut carg_val: &mut [i64] = alloc<i64>(256usize * 16usize) in r

    let mut cur_sname_o: usize = 0usize
    let mut cur_sname_l: usize = 0usize
    let mut in_struct: bool = false

    let mut li: usize = 0usize
    while li < n_lines {
      let raw_s: usize = line_off[li]
      let raw_e: usize = line_end[li]
      let s: usize = g_skip_ws(src, raw_s, raw_e)
      let e: usize = g_trim_end(src, s, raw_e)
      if s >= e { li = li + 1usize; continue }
      if g_starts_with(src, s, e, "struct ") {
        let ns: usize = s + 7usize
        let ne: usize = g_word_end(src, ns, e)
        cur_sname_o = ns
        cur_sname_l = ne - ns
        in_struct = true
      } else if in_struct && g_eq_str(src, s, e, "}") {
        in_struct = false
      } else if in_struct && g_find_byte(src, s, e, 58u8) < e {
        let col_p: usize = g_find_byte(src, s, e, 58u8)
        if g_contains_str(src, col_p, e, "&") || g_contains_str(src, col_p, e, "*") {
          if cur_sname_l > 0usize && sv_cnt < 256usize {
            let mut dup: bool = false
            let mut q: usize = 0usize
            while q < sv_cnt {
              if g_eq_range(src, sv_off[q], sv_off[q] + sv_len[q], cur_sname_o, cur_sname_o + cur_sname_l) {
                dup = true
                break
              }
              q = q + 1usize
            }
            if !dup {
              sv_off[sv_cnt] = cur_sname_o
              sv_len[sv_cnt] = cur_sname_l
              sv_cnt = sv_cnt + 1usize
            }
          }
        }
      } else if g_starts_with(src, s, e, "fn ") {
        let lp: usize = g_find_byte(src, s + 3usize, e, 40u8)
        let rp: usize = g_find_str(src, lp, e, ") ->")
        if lp < e && rp < e && fn_cnt < 256usize {
          let fi: usize = fn_cnt
          fn_no[fi] = s + 3usize
          fn_nl[fi] = lp - (s + 3usize)
          let mut p_idx: usize = 0usize
          let mut pp: usize = lp + 1usize
          while pp < rp && p_idx < 16usize {
            pp = g_skip_ws(src, pp, rp)
            if pp >= rp { break }
            let mut pe: usize = g_find_byte(src, pp, rp, 44u8)
            if pe > rp { pe = rp }
            let is_w: bool = g_starts_with(src, pp, pe, "inout ") || g_starts_with(src, pp, pe, "sink ")
            fn_modes[fi * 16usize + p_idx] = if is_w { 1u8 } else { 0u8 }
            p_idx = p_idx + 1usize
            pp = if pe < rp { pe + 1usize } else { rp }
          }
          fn_nparams[fi] = p_idx
          fn_cnt = fn_cnt + 1usize
        }
      }
      li = li + 1usize
    }

    // Pass 1b: collect 1-hop constant integer arguments AND single-param return provenance.
    let mut c_vals: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut c_known: &mut [u8] = alloc<u8>(G_MAX_VALS) in r
    let mut c_from_p: &mut [i32] = alloc<i32>(G_MAX_VALS) in r
    let mut scan_i: usize = 0usize
    let mut cur_fid_s: i32 = -1i32
    while scan_i < n_lines {
      let s0: usize = g_skip_ws(src, line_off[scan_i], line_end[scan_i])
      let e0: usize = g_trim_end(src, s0, line_end[scan_i])
      if !g_starts_with(src, s0, e0, "fn ") { scan_i = scan_i + 1usize; continue }
      let lp_s0: usize = g_find_byte(src, s0 + 3usize, e0, 40u8)
      cur_fid_s = if lp_s0 < e0 { gw_find_fn(src, fn_no, fn_nl, fn_cnt, s0 + 3usize, lp_s0) } else { -1i32 }
      let mut q: usize = 0usize
      while q < G_MAX_VALS { c_known[q] = 0u8; c_vals[q] = 0i64; c_from_p[q] = -1i32; q = q + 1usize }
      if cur_fid_s >= 0i32 && lp_s0 < e0 {
        let rp_s0: usize = g_find_str(src, lp_s0, e0, ") ->")
        let mut p_k: usize = 0usize
        let mut pp0: usize = lp_s0 + 1usize
        while pp0 < rp_s0 && p_k < 16usize {
          pp0 = g_skip_ws(src, pp0, rp_s0)
          if pp0 >= rp_s0 { break }
          let pe0: usize = g_find_byte(src, pp0, rp_s0, 44u8)
          let pe_end: usize = if pe0 < rp_s0 { pe0 } else { rp_s0 }
          let pct0: usize = g_find_byte(src, pp0, pe_end, 37u8)
          if pct0 < pe_end {
            let pid0: i64 = g_parse_uint_at(src, pct0 + 1usize, pe_end)
            if pid0 >= 0i64 && (pid0 as usize) < G_MAX_VALS {
              c_from_p[pid0 as usize] = p_k as i32
            }
          }
          p_k = p_k + 1usize
          pp0 = if pe_end < rp_s0 { pe_end + 1usize } else { rp_s0 }
        }
      }
      let mut ret_seen: i32 = -2i32 // -2=none, -1=mixed, >=0=unique param idx
      let mut p0_id_s: i64 = -1i64
      let mut p0_fh_seen: i64 = -2i64 // -2=none, -1=whole/mixed, >=0=unique field hash
      if cur_fid_s >= 0i32 && lp_s0 < e0 {
        let rp_s0b: usize = g_find_str(src, lp_s0, e0, ") ->")
        let pct_p0: usize = g_find_byte(src, lp_s0 + 1usize, rp_s0b, 37u8)
        if pct_p0 < rp_s0b { p0_id_s = g_parse_uint_at(src, pct_p0 + 1usize, rp_s0b) }
      }
      let mut k: usize = scan_i + 1usize
      while k < n_lines {
        let ls: usize = g_skip_ws(src, line_off[k], line_end[k])
        let le: usize = g_trim_end(src, ls, line_end[k])
        if g_eq_str(src, ls, le, "}") && g_skip_ws(src, line_off[k], line_end[k]) - line_off[k] <= 2usize {
          break
        }
        let eq: usize = g_find_str(src, ls, le, " = ")
        if ls < le && src[ls] == 37u8 && eq < le {
          let dst_id: i64 = g_parse_uint_at(src, ls + 1usize, eq)
          let bs: usize = eq + 3usize
          if dst_id >= 0i64 && (dst_id as usize) < G_MAX_VALS {
            let du: usize = dst_id as usize
            if g_starts_with(src, bs, le, "const int ") {
              c_vals[du] = g_parse_signed_at(src, bs + 10usize, le)
              c_known[du] = 1u8
            } else if g_starts_with(src, bs, le, "const uint ") {
              c_vals[du] = g_parse_signed_at(src, bs + 11usize, le)
              c_known[du] = 1u8
            } else if g_starts_with(src, bs, le, "copy ") {
              let mut ops: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
              if g_collect_vals(src, bs, le, &mut ops) >= 1usize && ops[0usize] >= 0i64 && (ops[0usize] as usize) < G_MAX_VALS {
                if c_known[ops[0usize] as usize] == 1u8 {
                  c_vals[du] = c_vals[ops[0usize] as usize]
                  c_known[du] = 1u8
                }
                if c_from_p[ops[0usize] as usize] >= 0i32 { c_from_p[du] = c_from_p[ops[0usize] as usize] }
              }
            } else if g_starts_with(src, bs, le, "cast ") {
              let mut ops: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
              if g_collect_vals(src, bs, le, &mut ops) >= 1usize && ops[0usize] >= 0i64 && (ops[0usize] as usize) < G_MAX_VALS {
                if c_from_p[ops[0usize] as usize] >= 0i32 { c_from_p[du] = c_from_p[ops[0usize] as usize] }
              }
            }
          }
        }
        if g_starts_with(src, ls, le, "return ") {
          let mut rops: [i64; 2] = [-1i64, -1i64]
          if g_collect_vals(src, ls, le, &mut rops) >= 1usize && rops[0usize] >= 0i64 && (rops[0usize] as usize) < G_MAX_VALS {
            let rp_hit: i32 = c_from_p[rops[0usize] as usize]
            if rp_hit >= 0i32 {
              if ret_seen == -2i32 { ret_seen = rp_hit }
              else if ret_seen != rp_hit { ret_seen = -1i32 }
            } else {
              ret_seen = -1i32
            }
          } else {
            ret_seen = -1i32
          }
        }
        let call_p: usize = g_find_str(src, ls, le, "call ")
        if call_p < le {
          let ns: usize = call_p + 5usize
          let lp2: usize = g_find_byte(src, ns, le, 40u8)
          let rp2: usize = g_find_byte(src, lp2, le, 41u8)
          if lp2 < rp2 && rp2 <= le {
            let fid: i32 = gw_find_fn(src, fn_no, fn_nl, fn_cnt, ns, lp2)
            if fid >= 0i32 {
              let mut args: [i64; 16] = [-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64]
              let na: usize = g_collect_vals(src, lp2 + 1usize, rp2, &mut args)
              let mut ai: usize = 0usize
              while ai < na && ai < 16usize {
                let slot_i: usize = (fid as usize) * 16usize + ai
                let aid: i64 = args[ai]
                if aid >= 0i64 && (aid as usize) < G_MAX_VALS && c_known[aid as usize] == 1u8 {
                  let av: i64 = c_vals[aid as usize]
                  if carg_state[slot_i] == 0u8 {
                    carg_state[slot_i] = 1u8
                    carg_val[slot_i] = av
                  } else if carg_state[slot_i] == 1u8 && carg_val[slot_i] != av {
                    carg_state[slot_i] = 2u8
                  }
                } else {
                  carg_state[slot_i] = 2u8
                }
                ai = ai + 1usize
              }
            }
          }
        }
        if p0_id_s >= 0i64 && p0_fh_seen != -1i64 {
          let p0_scan_s: usize = if eq < le { eq + 3usize } else { ls }
          let mut p0_ops: [i64; 16] = [-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64]
          let np0: usize = g_collect_vals(src, p0_scan_s, le, &mut p0_ops)
          let mut uses_p0: bool = false
          let mut qi0: usize = 0usize
          while qi0 < np0 { if p0_ops[qi0] == p0_id_s { uses_p0 = true; break }; qi0 = qi0 + 1usize }
          if uses_p0 {
            if (g_find_str(src, ls, le, " = field_get ") < le || g_find_str(src, ls, le, " = field_addr ") < le) && p0_ops[0usize] == p0_id_s {
              let q0_p: usize = g_find_byte(src, p0_scan_s, le, 34u8)
              let q1_p: usize = if q0_p < le { g_find_byte(src, q0_p + 1usize, le, 34u8) } else { le }
              if q0_p < q1_p && q1_p < le {
                let fh_p: i64 = g_hash_range(src, q0_p + 1usize, q1_p)
                if p0_fh_seen == -2i64 { p0_fh_seen = fh_p }
                else if p0_fh_seen != fh_p { p0_fh_seen = -1i64 }
              } else {
                p0_fh_seen = -1i64
              }
            } else {
              p0_fh_seen = -1i64
            }
          }
        }
        k = k + 1usize
      }
      if cur_fid_s >= 0i32 && ret_seen >= 0i32 { fn_ret_param[cur_fid_s as usize] = ret_seen }
      if cur_fid_s >= 0i32 && p0_fh_seen >= 0i64 { fn_p0_only_fh[cur_fid_s as usize] = p0_fh_seen }
      scan_i = k + 1usize
    }

    // Pass 2: analyze each function body.
    let mut sure_total: usize = 0usize
    let mut not_sure_total: usize = 0usize

    let mut cv: &mut [i64] = alloc<i64>(G_MAX_VALS * G_VIEWS_PER_VAL) in r
    let mut slot: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut kept: &mut [u8] = alloc<u8>(G_MAX_VALS) in r
    let mut holdty: &mut [u8] = alloc<u8>(G_MAX_VALS) in r
    let mut is_raw: &mut [u8] = alloc<u8>(G_MAX_VALS) in r
    let mut lo: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut hi: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut sym_id: &mut [i64] = alloc<i64>(G_MAX_VALS) in r

    let mut vroot: &mut [i64] = alloc<i64>(G_MAX_VIEWS) in r
    let mut vpar: &mut [i64] = alloc<i64>(G_MAX_VIEWS) in r
    let mut vps: &mut [usize] = alloc<usize>(G_MAX_VIEWS) in r
    let mut vpn: &mut [usize] = alloc<usize>(G_MAX_VIEWS) in r
    let mut vborn: &mut [i64] = alloc<i64>(G_MAX_VIEWS) in r
    let mut vlast: &mut [i64] = alloc<i64>(G_MAX_VIEWS) in r
    let mut vlastw: &mut [i64] = alloc<i64>(G_MAX_VIEWS) in r

    let mut pool: &mut [i64] = alloc<i64>(G_MAX_PATH_WORDS) in r
    let mut pool_len: &mut [usize] = alloc<usize>(1usize) in r

    // Events: (line_rel, view_id, is_write, call_arg_idx, block_id)
    let mut ev_t: &mut [i64] = alloc<i64>(G_MAX_VIEWS * 4usize) in r
    let mut ev_v: &mut [i64] = alloc<i64>(G_MAX_VIEWS * 4usize) in r
    let mut ev_w: &mut [u8] = alloc<u8>(G_MAX_VIEWS * 4usize) in r
    let mut ev_c: &mut [i64] = alloc<i64>(G_MAX_VIEWS * 4usize) in r
    let mut ev_bb: &mut [i64] = alloc<i64>(G_MAX_VIEWS * 4usize) in r

    // Block starts, CFG successors (up to 4/block), back-edge loop spans, and lazy BFS cache.
    let mut bb_at: &mut [i64] = alloc<i64>(G_MAX_BLOCKS) in r
    let mut bb_succ: &mut [i64] = alloc<i64>(G_MAX_BLOCKS * 4usize) in r
    let mut bb_succ_n: &mut [usize] = alloc<usize>(G_MAX_BLOCKS) in r
    let mut reach: &mut [u8] = alloc<u8>(G_MAX_BLOCKS) in r
    let mut bfs_q: &mut [i64] = alloc<i64>(G_MAX_BLOCKS) in r
    let mut loop_s: &mut [i64] = alloc<i64>(256usize) in r
    let mut loop_e: &mut [i64] = alloc<i64>(256usize) in r
    let mut ev_dlast: &mut [i64] = alloc<i64>(G_MAX_VIEWS) in r
    let mut ev_dlastw: &mut [i64] = alloc<i64>(G_MAX_VIEWS) in r

    let mut li2: usize = 0usize
    while li2 < n_lines {
      let f_s: usize = g_skip_ws(src, line_off[li2], line_end[li2])
      let f_e: usize = g_trim_end(src, f_s, line_end[li2])
      if !g_starts_with(src, f_s, f_e, "fn ") { li2 = li2 + 1usize; continue }
      let first: usize = li2
      let lp_f: usize = g_find_byte(src, f_s + 3usize, f_e, 40u8)
      let fn_id: i32 = if lp_f < f_e { gw_find_fn(src, fn_no, fn_nl, fn_cnt, f_s + 3usize, lp_f) } else { -1i32 }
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
        slot[z] = -1i64
        kept[z] = 0u8
        holdty[z] = 0u8
        is_raw[z] = 0u8
        lo[z] = -1i64
        hi[z] = -1i64
        sym_id[z] = -1i64
        z = z + 1usize
      }
      z = 0usize
      while z < G_MAX_VALS * G_VIEWS_PER_VAL { cv[z] = -1i64; z = z + 1usize }
      z = 0usize
      while z < G_MAX_BLOCKS { bb_at[z] = -1i64; bb_succ_n[z] = 0usize; z = z + 1usize }
      z = 0usize
      while z < G_MAX_BLOCKS * 4usize { bb_succ[z] = -1i64; z = z + 1usize }
      pool_len[0usize] = 0usize
      let mut v_cnt: usize = 0usize
      let mut ev_cnt: usize = 0usize
      let mut loop_cnt: usize = 0usize
      let mut cur_bb_w: i64 = 0i64

      // Collect block starts, CFG successors, and back-edges.
      let mut j: usize = 1usize
      while j < f_len {
        let bs: usize = g_skip_ws(src, line_off[first + j], line_end[first + j])
        let be: usize = g_trim_end(src, bs, line_end[first + j])
        if g_starts_with(src, bs, be, "bb") && be > bs + 2usize && src[be - 1usize] == 58u8 {
          let bid: i64 = g_parse_uint_at(src, bs + 2usize, be - 1usize)
          if bid >= 0i64 && (bid as usize) < G_MAX_BLOCKS {
            bb_at[bid as usize] = j as i64
          }
        }
        j = j + 1usize
      }
      j = 1usize
      let mut scan_bb: i64 = 0i64
      while j < f_len {
        let bs2: usize = g_skip_ws(src, line_off[first + j], line_end[first + j])
        let be2: usize = g_trim_end(src, bs2, line_end[first + j])
        if g_starts_with(src, bs2, be2, "bb") && be2 > bs2 + 2usize && src[be2 - 1usize] == 58u8 {
          let bid2: i64 = g_parse_uint_at(src, bs2 + 2usize, be2 - 1usize)
          if bid2 >= 0i64 && (bid2 as usize) < G_MAX_BLOCKS { scan_bb = bid2 }
        } else if g_starts_with(src, bs2, be2, "goto ") || g_starts_with(src, bs2, be2, "branch ") {
          let mut bbs: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
          let nb: usize = g_collect_blocks(src, bs2, be2, &mut bbs)
          let mut bi: usize = 0usize
          while bi < nb {
            let b_id: i64 = bbs[bi]
            if b_id >= 0i64 && (b_id as usize) < G_MAX_BLOCKS {
              if scan_bb >= 0i64 && (scan_bb as usize) < G_MAX_BLOCKS {
                let sbu: usize = scan_bb as usize
                if bb_succ_n[sbu] < 4usize {
                  bb_succ[sbu * 4usize + bb_succ_n[sbu]] = b_id
                  bb_succ_n[sbu] = bb_succ_n[sbu] + 1usize
                }
              }
              let tgt_j: i64 = bb_at[b_id as usize]
              if tgt_j >= 0i64 && tgt_j <= (j as i64) && loop_cnt < 256usize {
                loop_s[loop_cnt] = tgt_j
                loop_e[loop_cnt] = j as i64
                loop_cnt = loop_cnt + 1usize
              }
            }
            bi = bi + 1usize
          }
        }
        j = j + 1usize
      }

      // Seed function parameters as root views (for view/struct params) and 1-hop constant ints.
      let rp_f: usize = g_find_str(src, lp_f, f_e, ") ->")
      if lp_f < f_e && rp_f < f_e {
        let mut p_idx: usize = 0usize
        let mut pp: usize = lp_f + 1usize
        while pp < rp_f {
          pp = g_skip_ws(src, pp, rp_f)
          if pp >= rp_f { break }
          let mut pe: usize = g_find_byte(src, pp, rp_f, 44u8)
          if pe > rp_f { pe = rp_f }
          let pct: usize = g_find_byte(src, pp, pe, 37u8)
          if pct < pe {
            let pid: i64 = g_parse_uint_at(src, pct + 1usize, pe)
            if pid >= 0i64 && (pid as usize) < G_MAX_VALS {
              let pu: usize = pid as usize
              sym_id[pu] = pid
              if fn_id >= 0i32 && p_idx < 16usize {
                let cs_i: usize = (fn_id as usize) * 16usize + p_idx
                if carg_state[cs_i] == 1u8 && carg_val[cs_i] >= 0i64 {
                  lo[pu] = carg_val[cs_i]
                  hi[pu] = carg_val[cs_i]
                }
              }
              let p_col: usize = g_find_byte(src, pct, pe, 58u8)
              if p_col < pe && (g_ty_holds_view(src, p_col + 1usize, pe, sv_off, sv_len, sv_cnt) || g_ty_is_tensor(src, p_col + 1usize, pe)) {
                if v_cnt < G_MAX_VIEWS {
                  vroot[v_cnt] = pid
                  vpar[v_cnt] = -1i64
                  vps[v_cnt] = 0usize
                  vpn[v_cnt] = 0usize
                  vborn[v_cnt] = 0i64
                  vlast[v_cnt] = 0i64
                  vlastw[v_cnt] = 0i64
                  gw_add_view(cv, pu, v_cnt as i64)
                  v_cnt = v_cnt + 1usize
                }
              }
            }
          }
          p_idx = p_idx + 1usize
          pp = if pe < rp_f { pe + 1usize } else { rp_f }
        }
      }

      // Walk instructions in function body.
      j = 1usize
      while j < f_len {
        let ls: usize = g_skip_ws(src, line_off[first + j], line_end[first + j])
        let le: usize = g_trim_end(src, ls, line_end[first + j])
        if g_starts_with(src, ls, le, "bb") && le > ls + 2usize && src[le - 1usize] == 58u8 {
          let bid_w: i64 = g_parse_uint_at(src, ls + 2usize, le - 1usize)
          if bid_w >= 0i64 && (bid_w as usize) < G_MAX_BLOCKS { cur_bb_w = bid_w }
          j = j + 1usize
          continue
        }
        if ls >= le || g_starts_with(src, ls, le, "goto ") || g_starts_with(src, ls, le, "branch ") || g_starts_with(src, ls, le, "return") || g_starts_with(src, ls, le, "trap ") || g_starts_with(src, ls, le, "unreachable") || g_starts_with(src, ls, le, "region_enter") || g_starts_with(src, ls, le, "region_exit") || g_starts_with(src, ls, le, "assert ") || g_starts_with(src, ls, le, "assume_fact ") {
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

        // Parse optional interval fact `[lo..=hi]` on result value.
        if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS {
          sym_id[d_u] = d_id
          let mut flo: [i64; 1] = [-1i64]
          let mut fhi: [i64; 1] = [-1i64]
          if g_parse_fact(src, body_s, le, &mut flo, &mut fhi) {
            if flo[0usize] >= 0i64 { lo[d_u] = flo[0usize] }
            if fhi[0usize] >= 0i64 { hi[d_u] = fhi[0usize] }
          }
        }

        let mut ops: [i64; 16] = [-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64]
        let n_ops: usize = g_collect_vals(src, body_s, le, &mut ops)

        if g_eq_str(src, body_s, we, "const") {
          if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS {
            if g_starts_with(src, body_s, le, "const int ") {
              let v0: i64 = g_parse_signed_at(src, body_s + 10usize, le)
              if v0 >= 0i64 { lo[d_u] = v0; hi[d_u] = v0 }
            } else if g_starts_with(src, body_s, le, "const uint ") {
              let v0: i64 = g_parse_signed_at(src, body_s + 11usize, le)
              if v0 >= 0i64 { lo[d_u] = v0; hi[d_u] = v0 }
            }
          }
        } else if g_eq_str(src, body_s, we, "mark") {
          if g_starts_with(src, body_s, le, "mark raw ") && n_ops >= 1usize {
            let rx: i64 = ops[0usize]
            if rx >= 0i64 && (rx as usize) < G_MAX_VALS {
              is_raw[rx as usize] = 1u8
              gw_clear_views(cv, rx as usize)
            }
          } else if g_starts_with(src, body_s, le, "mark mut_immut ") {
            gw_report(f_code, f_line, f_hash, f_cnt, src, ls, le, first + j + 1usize, FC_BORROW_ALIAS, 1i32, fn_name_o, fn_name_e, "declare the binding with `let mut` before taking a mutable borrow")
            sure_total = sure_total + 1usize
          }
        } else if g_eq_str(src, body_s, we, "binop") && has_d && n_ops >= 2usize {
          let a0: i64 = ops[0usize]
          let a1: i64 = ops[1usize]
          if a0 >= 0i64 && a1 >= 0i64 && (a0 as usize) < G_MAX_VALS && (a1 as usize) < G_MAX_VALS {
            let au: usize = a0 as usize
            let bu: usize = a1 as usize
            if g_starts_with(src, body_s, le, "binop add ") && lo[au] >= 0i64 && hi[au] >= 0i64 && lo[bu] >= 0i64 && hi[bu] >= 0i64 {
              lo[d_u] = lo[au] + lo[bu]
              hi[d_u] = hi[au] + hi[bu]
            } else if g_starts_with(src, body_s, le, "binop sub ") && lo[au] >= 0i64 && hi[au] >= 0i64 && lo[bu] >= 0i64 && hi[bu] >= 0i64 && lo[au] >= hi[bu] {
              lo[d_u] = lo[au] - hi[bu]
              hi[d_u] = hi[au] - lo[bu]
            }
          }
        } else if g_eq_str(src, body_s, we, "slot_alloc") || g_eq_str(src, body_s, we, "region_alloc") {
          if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS && v_cnt < G_MAX_VIEWS {
            vroot[v_cnt] = d_id + 100000i64 * ((j + 1usize) as i64)
            vpar[v_cnt] = -1i64
            vps[v_cnt] = 0usize
            vpn[v_cnt] = 0usize
            vborn[v_cnt] = j as i64
            vlast[v_cnt] = 0i64
            vlastw[v_cnt] = 0i64
            gw_add_view(cv, d_u, v_cnt as i64)
            v_cnt = v_cnt + 1usize
            if g_eq_str(src, body_s, we, "slot_alloc") {
              slot[d_u] = d_id
              if g_ty_holds_view(src, body_s, le, sv_off, sv_len, sv_cnt) {
                holdty[d_u] = 1u8
              }
            }
          }
        } else if g_eq_str(src, body_s, we, "field_addr") || g_eq_str(src, body_s, we, "index_addr") || g_eq_str(src, body_s, we, "slice_view") || g_starts_with(src, body_s, le, "intrinsic \"subslice") {
          if has_d && n_ops >= 1usize && ops[0usize] >= 0i64 && (ops[0usize] as usize) < G_MAX_VALS {
            let b_u: usize = ops[0usize] as usize
            if is_raw[b_u] == 0u8 {
              slot[d_u] = slot[b_u]
              let mut qi: usize = 0usize
              while qi < G_VIEWS_PER_VAL {
                let from_v: i64 = cv[b_u * G_VIEWS_PER_VAL + qi]
                if from_v >= 0i64 && (from_v as usize) < v_cnt && v_cnt < G_MAX_VIEWS {
                  let fv: usize = from_v as usize
                  let mut np: i64 = -1i64
                  if g_eq_str(src, body_s, we, "field_addr") {
                    let q0: usize = g_find_byte(src, body_s, le, 34u8)
                    let q1: usize = if q0 < le { g_find_byte(src, q0 + 1usize, le, 34u8) } else { le }
                    let fh: i64 = g_hash_range(src, q0 + 1usize, q1)
                    np = g_path_clone_extend(pool, pool_len, vps[fv], vpn[fv], PK_FIELD, fh, fh, -1i64, -1i64)
                  } else if g_eq_str(src, body_s, we, "index_addr") && n_ops >= 2usize && ops[1usize] >= 0i64 && (ops[1usize] as usize) < G_MAX_VALS {
                    let ix: usize = ops[1usize] as usize
                    let ilo: i64 = lo[ix]
                    let ihi: i64 = if hi[ix] >= 0i64 { hi[ix] + 1i64 } else { -1i64 }
                    np = g_path_clone_extend(pool, pool_len, vps[fv], vpn[fv], PK_INDEX, ilo, ihi, sym_id[ix], -1i64)
                  } else if g_eq_str(src, body_s, we, "intrinsic") && n_ops >= 3usize && ops[1usize] >= 0i64 && ops[2usize] >= 0i64 && (ops[1usize] as usize) < G_MAX_VALS && (ops[2usize] as usize) < G_MAX_VALS {
                    let lx: usize = ops[1usize] as usize
                    let hx: usize = ops[2usize] as usize
                    np = g_path_clone_extend(pool, pool_len, vps[fv], vpn[fv], PK_RANGE, lo[lx], hi[hx], sym_id[lx], sym_id[hx])
                  } else {
                    np = vps[fv] as i64
                  }
                  if np >= 0i64 {
                    let new_n: usize = if g_eq_str(src, body_s, we, "slice_view") { vpn[fv] } else { vpn[fv] + 1usize }
                    vroot[v_cnt] = vroot[fv]
                    vpar[v_cnt] = from_v
                    vps[v_cnt] = np as usize
                    vpn[v_cnt] = new_n
                    vborn[v_cnt] = j as i64
                    vlast[v_cnt] = 0i64
                    vlastw[v_cnt] = 0i64
                    gw_add_view(cv, d_u, v_cnt as i64)
                    v_cnt = v_cnt + 1usize
                  }
                }
                qi = qi + 1usize
              }
            }
          }
        } else if g_eq_str(src, body_s, we, "load") || g_eq_str(src, body_s, we, "index_get") || g_eq_str(src, body_s, we, "field_get") {
          if n_ops >= 1usize && ops[0usize] >= 0i64 && (ops[0usize] as usize) < G_MAX_VALS {
            let b_u: usize = ops[0usize] as usize
            let is_len: bool = g_eq_str(src, body_s, we, "field_get") && g_contains_str(src, body_s, le, "\"len\"")
            let through: bool = g_eq_str(src, body_s, we, "index_get") && slot[b_u] >= 0i64 && (slot[b_u] as usize) < G_MAX_VALS && kept[slot[b_u] as usize] == 1u8
            let c_u: usize = if through { slot[b_u] as usize } else { b_u }
            if !is_len && is_raw[c_u] == 0u8 {
              let mut qi: usize = 0usize
              while qi < G_VIEWS_PER_VAL {
                let w: i64 = cv[c_u * G_VIEWS_PER_VAL + qi]
                if w >= 0i64 && (w as usize) < v_cnt {
                  let wu: usize = w as usize
                  let skip_self: bool = through && (vroot[wu] % 100000i64 == (c_u as i64))
                  let skip_slot: bool = g_eq_str(src, body_s, we, "load") && slot[b_u] >= 0i64 && (vroot[wu] % 100000i64 != slot[b_u])
                  if !skip_self && !skip_slot {
                    let mut use_v: i64 = w
                    if !g_eq_str(src, body_s, we, "load") && v_cnt < G_MAX_VIEWS {
                      let mut np2: i64 = -1i64
                      if g_eq_str(src, body_s, we, "field_get") {
                        let q0: usize = g_find_byte(src, body_s, le, 34u8)
                        let q1: usize = if q0 < le { g_find_byte(src, q0 + 1usize, le, 34u8) } else { le }
                        let fh: i64 = g_hash_range(src, q0 + 1usize, q1)
                        np2 = g_path_clone_extend(pool, pool_len, vps[wu], vpn[wu], PK_FIELD, fh, fh, -1i64, -1i64)
                      } else if n_ops >= 2usize && ops[1usize] >= 0i64 && (ops[1usize] as usize) < G_MAX_VALS {
                        let ix: usize = ops[1usize] as usize
                        let ilo: i64 = lo[ix]
                        let ihi: i64 = if hi[ix] >= 0i64 { hi[ix] + 1i64 } else { -1i64 }
                        np2 = g_path_clone_extend(pool, pool_len, vps[wu], vpn[wu], PK_INDEX, ilo, ihi, sym_id[ix], -1i64)
                      }
                      if np2 >= 0i64 {
                        vroot[v_cnt] = vroot[wu]
                        vpar[v_cnt] = w
                        vps[v_cnt] = np2 as usize
                        vpn[v_cnt] = vpn[wu] + 1usize
                        vborn[v_cnt] = j as i64
                        vlast[v_cnt] = 0i64
                        vlastw[v_cnt] = 0i64
                        use_v = v_cnt as i64
                        v_cnt = v_cnt + 1usize
                      }
                    }
                    if ev_cnt < G_MAX_VIEWS * 4usize {
                      // When `load %base` produces a struct/array value strictly to read one field/index next,
                      // skip the coarse whole-object read event (view_beside_mut_ok.ph).
                      let mut skip_whole_load: bool = false
                      if has_d && g_eq_str(src, body_s, we, "load") && !g_ty_holds_view(src, ty_s, eq, sv_off, sv_len, sv_cnt) && !g_ty_is_tensor(src, ty_s, eq) {
                        if g_find_byte(src, ty_s, eq, 91u8) < eq || g_find_str(src, ty_s, eq, "struct ") < eq {
                          // Check if next 1-2 lines only consume d_id via index_get/field_get.
                          let mut nxt_k: usize = j + 1usize
                          while nxt_k < f_len && nxt_k <= j + 3usize {
                            let ns: usize = g_skip_ws(src, line_off[first + nxt_k], line_end[first + nxt_k])
                            let ne: usize = g_trim_end(src, ns, line_end[first + nxt_k])
                            let neq: usize = g_find_str(src, ns, ne, " = ")
                            let nbs: usize = if neq < ne { g_skip_ws(src, neq + 3usize, ne) } else { ns }
                            if g_starts_with(src, nbs, ne, "index_get ") || g_starts_with(src, nbs, ne, "field_get ") {
                              let mut nops: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
                              if g_collect_vals(src, nbs, ne, &mut nops) >= 1usize && nops[0usize] == d_id {
                                skip_whole_load = true
                                break
                              }
                            }
                            nxt_k = nxt_k + 1usize
                          }
                        }
                      }
                      if !skip_whole_load {
                        ev_t[ev_cnt] = j as i64
                        ev_v[ev_cnt] = use_v
                        ev_w[ev_cnt] = 0u8
                        ev_c[ev_cnt] = -1i64
                        ev_bb[ev_cnt] = cur_bb_w
                        ev_cnt = ev_cnt + 1usize
                      } else if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS {
                        // Preserve exact view provenance on `d_id` so the following index_get/field_get
                        // performs a precise element/field-level overlap check!
                        gw_add_view(cv, d_u, use_v)
                      }
                    }
                    // For field_get/index_get returning a VIEW (NOT an owned tensor!), attach the precise child path view to dst!
                    if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS && !g_eq_str(src, body_s, we, "load") && g_ty_holds_view(src, ty_s, eq, sv_off, sv_len, sv_cnt) {
                      gw_add_view(cv, d_u, use_v)
                    }
                  }
                }
                qi = qi + 1usize
              }
            }
            if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS && (g_ty_holds_view(src, ty_s, eq, sv_off, sv_len, sv_cnt) || (g_eq_str(src, body_s, we, "load") && g_ty_is_tensor(src, ty_s, eq))) {
              let s_u: i64 = if g_eq_str(src, body_s, we, "load") { slot[b_u] } else { -1i64 }
              let mut got_some: bool = false
              if s_u >= 0i64 && (s_u as usize) < G_MAX_VALS {
                let mut qi: usize = 0usize
                while qi < G_VIEWS_PER_VAL {
                  let w: i64 = cv[(s_u as usize) * G_VIEWS_PER_VAL + qi]
                  if w >= 0i64 && (w as usize) < v_cnt && (vroot[w as usize] % 100000i64 != s_u) {
                    gw_add_view(cv, d_u, w)
                    got_some = true
                  }
                  qi = qi + 1usize
                }
              }
              if !got_some && is_raw[b_u] == 0u8 && (g_eq_str(src, body_s, we, "load") || (g_find_byte(src, ty_s, eq, 38u8) >= eq && g_find_byte(src, ty_s, eq, 42u8) >= eq)) {
                let mut qi: usize = 0usize
                while qi < G_VIEWS_PER_VAL {
                  let w: i64 = cv[b_u * G_VIEWS_PER_VAL + qi]
                  if w >= 0i64 { gw_add_view(cv, d_u, w) }
                  qi = qi + 1usize
                }
              }
            }
          }
        } else if g_eq_str(src, body_s, we, "store") || g_eq_str(src, body_s, we, "index_set") {
          if n_ops >= 2usize && ops[0usize] >= 0i64 && (ops[0usize] as usize) < G_MAX_VALS {
            let b_u: usize = ops[0usize] as usize
            let val_id: i64 = ops[n_ops - 1usize]
            let through: bool = g_eq_str(src, body_s, we, "index_set") && slot[b_u] >= 0i64 && (slot[b_u] as usize) < G_MAX_VALS && kept[slot[b_u] as usize] == 1u8
            let c_u: usize = if through { slot[b_u] as usize } else { b_u }
            if is_raw[c_u] == 0u8 {
              let mut qi: usize = 0usize
              while qi < G_VIEWS_PER_VAL {
                let w: i64 = cv[c_u * G_VIEWS_PER_VAL + qi]
                if w >= 0i64 && (w as usize) < v_cnt {
                  let wu: usize = w as usize
                  let match_owner: bool = if through {
                    vroot[wu] % 100000i64 != (c_u as i64)
                  } else {
                    slot[b_u] < 0i64 || (vroot[wu] % 100000i64 == slot[b_u])
                  }
                  if match_owner {
                    let mut use_v: i64 = w
                    if g_eq_str(src, body_s, we, "index_set") && n_ops >= 3usize && ops[1usize] >= 0i64 && (ops[1usize] as usize) < G_MAX_VALS && v_cnt < G_MAX_VIEWS {
                      let ix: usize = ops[1usize] as usize
                      let ilo: i64 = lo[ix]
                      let ihi: i64 = if hi[ix] >= 0i64 { hi[ix] + 1i64 } else { -1i64 }
                      let np3: i64 = g_path_clone_extend(pool, pool_len, vps[wu], vpn[wu], PK_INDEX, ilo, ihi, sym_id[ix], -1i64)
                      if np3 >= 0i64 {
                        vroot[v_cnt] = vroot[wu]
                        vpar[v_cnt] = w
                        vps[v_cnt] = np3 as usize
                        vpn[v_cnt] = vpn[wu] + 1usize
                        vborn[v_cnt] = j as i64
                        vlast[v_cnt] = 0i64
                        vlastw[v_cnt] = 0i64
                        use_v = v_cnt as i64
                        v_cnt = v_cnt + 1usize
                      }
                    }
                    if ev_cnt < G_MAX_VIEWS * 4usize {
                      ev_t[ev_cnt] = j as i64
                      ev_v[ev_cnt] = use_v
                      ev_w[ev_cnt] = 1u8
                      ev_c[ev_cnt] = -1i64
                      ev_bb[ev_cnt] = cur_bb_w
                      ev_cnt = ev_cnt + 1usize
                    }
                  }
                }
                qi = qi + 1usize
              }
            }
            let s_id: i64 = slot[b_u]
            if s_id >= 0i64 && (s_id as usize) < G_MAX_VALS && g_eq_str(src, body_s, we, "store") {
              let su: usize = s_id as usize
              if (b_u as i64) == s_id {
                let mut qi: usize = 0usize
                while qi < G_VIEWS_PER_VAL {
                  let w: i64 = cv[su * G_VIEWS_PER_VAL + qi]
                  if w >= 0i64 && (w as usize) < v_cnt && (vroot[w as usize] % 100000i64 != s_id) {
                    cv[su * G_VIEWS_PER_VAL + qi] = -1i64
                  }
                  qi = qi + 1usize
                }
              }
              if val_id >= 0i64 && (val_id as usize) < G_MAX_VALS {
                let vu: usize = val_id as usize
                let mut qi: usize = 0usize
                while qi < G_VIEWS_PER_VAL {
                  let w: i64 = cv[vu * G_VIEWS_PER_VAL + qi]
                  if w >= 0i64 {
                    gw_add_view(cv, su, w)
                    if holdty[su] == 1u8 { kept[su] = 1u8 }
                  }
                  qi = qi + 1usize
                }
              }
            }
          }
        } else if g_eq_str(src, body_s, we, "call") || g_eq_str(src, body_s, we, "par_for") {
          let is_par: bool = g_eq_str(src, body_s, we, "par_for")
          let lp_c: usize = g_find_byte(src, body_s, le, 40u8)
          let mut cname_s: usize = body_s + 5usize
          if is_par {
            // par_for %s..%e [tile N] body_fn(...)
            let mut cp: usize = lp_c
            while cp > body_s && !g_is_ws(src[cp - 1usize]) { cp = cp - 1usize }
            cname_s = cp
          }
          let cfid: i32 = if lp_c < le && cname_s < lp_c { gw_find_fn(src, fn_no, fn_nl, fn_cnt, cname_s, lp_c) } else { -1i32 }
          let skip_n: usize = if is_par { 2usize } else { 0usize }
          let mut ai: usize = skip_n
          while ai < n_ops {
            let ax: i64 = ops[ai]
            if ax >= 0i64 && (ax as usize) < G_MAX_VALS {
              let au: usize = ax as usize
              if is_raw[au] == 0u8 {
                let p_pos: usize = ai - skip_n + (if is_par { 1usize } else { 0usize })
                let wr: bool = if cfid >= 0i32 && p_pos < fn_nparams[cfid as usize] && p_pos < 16usize {
                  fn_modes[(cfid as usize) * 16usize + p_pos] == 1u8
                } else {
                  true
                }
                let mut qi: usize = 0usize
                while qi < G_VIEWS_PER_VAL {
                  let w: i64 = cv[au * G_VIEWS_PER_VAL + qi]
                  if w >= 0i64 && ev_cnt < G_MAX_VIEWS * 4usize {
                    let mut use_call_v: i64 = w
                    if !is_par && p_pos == 0usize && cfid >= 0i32 && fn_p0_only_fh[cfid as usize] >= 0i64 && (w as usize) < v_cnt && v_cnt < G_MAX_VIEWS {
                      let wu_c: usize = w as usize
                      let fh_c: i64 = fn_p0_only_fh[cfid as usize]
                      let np_c: i64 = g_path_clone_extend(pool, pool_len, vps[wu_c], vpn[wu_c], PK_FIELD, fh_c, fh_c, -1i64, -1i64)
                      if np_c >= 0i64 {
                        vroot[v_cnt] = vroot[wu_c]
                        vpar[v_cnt] = w
                        vps[v_cnt] = np_c as usize
                        vpn[v_cnt] = vpn[wu_c] + 1usize
                        vborn[v_cnt] = j as i64
                        vlast[v_cnt] = 0i64
                        vlastw[v_cnt] = 0i64
                        use_call_v = v_cnt as i64
                        v_cnt = v_cnt + 1usize
                      }
                    }
                    ev_t[ev_cnt] = j as i64
                    ev_v[ev_cnt] = use_call_v
                    ev_w[ev_cnt] = if wr { 1u8 } else { 0u8 }
                    ev_c[ev_cnt] = ai as i64
                    ev_bb[ev_cnt] = cur_bb_w
                    ev_cnt = ev_cnt + 1usize
                  }
                  qi = qi + 1usize
                }
              }
            }
            ai = ai + 1usize
          }
          if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS && g_ty_holds_view(src, ty_s, eq, sv_off, sv_len, sv_cnt) {
            let rp_only: i32 = if cfid >= 0i32 { fn_ret_param[cfid as usize] } else { -1i32 }
            let mut ai2: usize = 0usize
            while ai2 < n_ops {
              if rp_only >= 0i32 && (ai2 as i32) != rp_only + (skip_n as i32) {
                ai2 = ai2 + 1usize
                continue
              }
              let ax2: i64 = ops[ai2]
              if ax2 >= 0i64 && (ax2 as usize) < G_MAX_VALS {
                let mut qi: usize = 0usize
                while qi < G_VIEWS_PER_VAL {
                  let w: i64 = cv[(ax2 as usize) * G_VIEWS_PER_VAL + qi]
                  if w >= 0i64 && (w as usize) < v_cnt && v_cnt < G_MAX_VIEWS {
                    let wu: usize = w as usize
                    vroot[v_cnt] = vroot[wu]
                    vpar[v_cnt] = w
                    vps[v_cnt] = vps[wu]
                    vpn[v_cnt] = vpn[wu]
                    vborn[v_cnt] = j as i64
                    vlast[v_cnt] = 0i64
                    vlastw[v_cnt] = 0i64
                    gw_add_view(cv, d_u, v_cnt as i64)
                    v_cnt = v_cnt + 1usize
                  }
                  qi = qi + 1usize
                }
              }
              ai2 = ai2 + 1usize
            }
          } else if has_d && d_id >= 0i64 && (d_id as usize) < G_MAX_VALS && g_ty_is_tensor(src, ty_s, eq) && v_cnt < G_MAX_VIEWS {
            vroot[v_cnt] = d_id + 100000i64 * ((j + 1usize) as i64)
            vpar[v_cnt] = -1i64
            vps[v_cnt] = 0usize
            vpn[v_cnt] = 0usize
            vborn[v_cnt] = j as i64
            vlast[v_cnt] = 0i64
            vlastw[v_cnt] = 0i64
            gw_add_view(cv, d_u, v_cnt as i64)
            v_cnt = v_cnt + 1usize
          }
        } else if has_d && (g_eq_str(src, body_s, we, "make_agg") || g_eq_str(src, body_s, we, "copy") || g_eq_str(src, body_s, we, "phi") || g_eq_str(src, body_s, we, "select") || g_eq_str(src, body_s, we, "cast")) {
          if g_eq_str(src, body_s, we, "copy") && n_ops >= 1usize && ops[0usize] >= 0i64 && (ops[0usize] as usize) < G_MAX_VALS {
            let src_u: usize = ops[0usize] as usize
            if lo[src_u] >= 0i64 { lo[d_u] = lo[src_u] }
            if hi[src_u] >= 0i64 { hi[d_u] = hi[src_u] }
            sym_id[d_u] = sym_id[src_u]
          }
          if !g_eq_str(src, body_s, we, "cast") || g_ty_holds_view(src, ty_s, eq, sv_off, sv_len, sv_cnt) {
            let mut ai3: usize = 0usize
            while ai3 < n_ops {
              let ax3: i64 = ops[ai3]
              if ax3 >= 0i64 && (ax3 as usize) < G_MAX_VALS && is_raw[ax3 as usize] == 0u8 {
                let mut qi: usize = 0usize
                while qi < G_VIEWS_PER_VAL {
                  let w: i64 = cv[(ax3 as usize) * G_VIEWS_PER_VAL + qi]
                  if w >= 0i64 { gw_add_view(cv, d_u, w) }
                  qi = qi + 1usize
                }
              }
              ai3 = ai3 + 1usize
            }
          }
        }
        j = j + 1usize
      }

      // Compute last use / last write per view (propagated up parent chain for fast pre-filter).
      let mut ei: usize = 0usize
      while ei < ev_cnt {
        gw_touch(vpar, vlast, vlastw, ev_v[ei], ev_t[ei], ev_w[ei] == 1u8)
        ei = ei + 1usize
      }
      // Extend liveness across loops containing a use of a view born before the loop.
      let mut vi: usize = 0usize
      while vi < v_cnt {
        let mut lq: usize = 0usize
        while lq < loop_cnt {
          if vborn[vi] < loop_s[lq] && vlast[vi] >= loop_s[lq] && vlast[vi] < loop_e[lq] {
            vlast[vi] = loop_e[lq]
          }
          if vborn[vi] < loop_s[lq] && vlastw[vi] >= loop_s[lq] && vlastw[vi] < loop_e[lq] {
            vlastw[vi] = loop_e[lq]
          }
          lq = lq + 1usize
        }
        vi = vi + 1usize
      }

      // Check every event against live overlapping views (exact child-event path overlap + lazy CFG reachability!)
      // and against sibling call arguments.
      let mut bfs_src: i64 = -1i64
      ei = 0usize
      while ei < ev_cnt {
        let t: i64 = ev_t[ei]
        let a_id: i64 = ev_v[ei]
        let wr: bool = ev_w[ei] == 1u8
        let ec_idx: i64 = ev_c[ei]
        let e_bb: i64 = ev_bb[ei]
        let ls_e: usize = g_skip_ws(src, line_off[first + (t as usize)], line_end[first + (t as usize)])
        let le_e: usize = g_trim_end(src, ls_e, line_end[first + (t as usize)])
        if a_id >= 0i64 && (a_id as usize) < v_cnt {
          let au: usize = a_id as usize
          let mut v2: usize = 0usize
          while v2 < v_cnt {
            if (v2 as i64) != a_id && vroot[v2] == vroot[au] && vborn[v2] < t {
              let alive: bool = if wr { vlast[v2] > t } else { vlastw[v2] > t }
              if alive && !g_is_ancestor(vpar, v2 as i64, a_id) {
                let ov_anc: i32 = g_paths_overlap(pool, vps[au], vpn[au], vps[v2], vpn[v2])
                if ov_anc == G_SURE {
                  // Verify against actual descendant/self event views `ev_v[e2]` (prevents coarse parent FPs
                  // like `[.p]` hiding disjoint `[.p, .src]` vs `[.p, .out]`) AND confirm CFG reachability!
                  let mut cfg_ok: bool = false
                  let mut e2: usize = 0usize
                  while e2 < ev_cnt {
                    let ev2_id: i64 = ev_v[e2]
                    if ev2_id >= 0i64 && (ev2_id as usize) < v_cnt && ev_t[e2] != t && (wr || ev_w[e2] == 1u8) {
                      let is_v2_or_desc: bool = ev2_id == (v2 as i64) || g_is_ancestor(vpar, v2 as i64, ev2_id)
                      if is_v2_or_desc && g_paths_overlap(pool, vps[au], vpn[au], vps[ev2_id as usize], vpn[ev2_id as usize]) == G_SURE {
                        let b2: i64 = ev_bb[e2]
                        if b2 == e_bb {
                          if ev_t[e2] > t { cfg_ok = true; break }
                          let mut lq2: usize = 0usize
                          while lq2 < loop_cnt {
                            if vborn[v2] < loop_s[lq2] && t >= loop_s[lq2] && t <= loop_e[lq2] && ev_t[e2] >= loop_s[lq2] && ev_t[e2] <= loop_e[lq2] {
                              cfg_ok = true; break
                            }
                            lq2 = lq2 + 1usize
                          }
                          if cfg_ok { break }
                        } else if e_bb >= 0i64 && (e_bb as usize) < G_MAX_BLOCKS && b2 >= 0i64 && (b2 as usize) < G_MAX_BLOCKS {
                          if bfs_src != e_bb {
                            let mut rq: usize = 0usize
                            while rq < G_MAX_BLOCKS { reach[rq] = 0u8; rq = rq + 1usize }
                            let mut qh: usize = 0usize
                            let mut qt: usize = 0usize
                            reach[e_bb as usize] = 1u8
                            bfs_q[qt] = e_bb
                            qt = qt + 1usize
                            while qh < qt {
                              let cur: usize = bfs_q[qh] as usize
                              qh = qh + 1usize
                              let sn: usize = bb_succ_n[cur]
                              let mut si: usize = 0usize
                              while si < sn {
                                let nxt: i64 = bb_succ[cur * 4usize + si]
                                if nxt >= 0i64 && (nxt as usize) < G_MAX_BLOCKS && reach[nxt as usize] == 0u8 && qt < G_MAX_BLOCKS {
                                  reach[nxt as usize] = 1u8
                                  bfs_q[qt] = nxt
                                  qt = qt + 1usize
                                }
                                si = si + 1usize
                              }
                            }
                            bfs_src = e_bb
                          }
                          if reach[b2 as usize] == 1u8 { cfg_ok = true; break }
                        }
                      }
                    }
                    e2 = e2 + 1usize
                  }
                  if cfg_ok {
                    gw_report(f_code, f_line, f_hash, f_cnt, src, ls_e, le_e, first + (t as usize) + 1usize, FC_BORROW_ALIAS, 1i32, fn_name_o, fn_name_e, "finish using the existing view before writing or borrowing the same place again")
                    sure_total = sure_total + 1usize
                  }
                }
              }
            }
            v2 = v2 + 1usize
          }
          // Check two arguments of the same call.
          if ec_idx >= 0i64 {
            let mut o: usize = 0usize
            while o < ev_cnt {
              if ev_t[o] == t && ev_c[o] > ec_idx && (wr || ev_w[o] == 1u8) {
                let b_id: i64 = ev_v[o]
                if b_id >= 0i64 && (b_id as usize) < v_cnt && vroot[b_id as usize] == vroot[au] {
                  let bu: usize = b_id as usize
                  let ov2: i32 = g_paths_overlap(pool, vps[au], vpn[au], vps[bu], vpn[bu])
                  if ov2 == G_SURE {
                    gw_report(f_code, f_line, f_hash, f_cnt, src, ls_e, le_e, first + (t as usize) + 1usize, FC_BORROW_ALIAS, 1i32, fn_name_o, fn_name_e, "pass non-overlapping slices or copy one argument before the call")
                    sure_total = sure_total + 1usize
                  } else if ov2 == G_MAYBE {
                    gw_report(f_code, f_line, f_hash, f_cnt, src, ls_e, le_e, first + (t as usize) + 1usize, FC_NOT_SURE, 0i32, fn_name_o, fn_name_e, "split with non-overlapping bounds so the call can be proven disjoint")
                    not_sure_total = not_sure_total + 1usize
                  }
                }
              }
              o = o + 1usize
            }
          }
        }
        ei = ei + 1usize
      }
      li2 = last_ln + 1usize
    }
    out_sure[0usize] = sure_total
    out_not_sure[0usize] = not_sure_total
    sure_total
  }
}
