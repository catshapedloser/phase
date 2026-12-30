// std/core/guard_doors.ph: Linear resource (`lin`) closing & stop-path checker.
// Checks that every `lin` value (`mark lin %v`) is closed on every exit path and flags
// `E_LIN_STOP` when a potentially-stopping call sits between open and close (naming both
// the stopping call and the open handle!). Uses `guard_promise` proven-call lines so a
// guarded call like `if n > 0 { half(n) }` is NOT flagged.
// Zero unsafe, zero extern "C", zero raw pointers.

use std::core::guard::{
  FC_LIN_OPEN, FC_LIN_STOP,
  G_MAX_BLOCKS, G_MAX_VALS,
  g_skip_ws, g_trim_end, g_starts_with, g_eq_str, g_eq_range,
  g_find_byte, g_find_str, g_word_end,
  g_parse_uint_at, g_parse_src_line, g_parse_src_name,
  g_collect_vals, g_collect_blocks, g_emit_finding_bytes
}

const GD_MAX_FNS: usize = 256usize

fn gd_push_byte(buf: &mut [u8], pos: &mut [usize], b: u8) {
  let p: usize = pos[0usize]
  if p < buf.len { buf[p] = b; pos[0usize] = p + 1usize }
}

fn gd_push_str(buf: &mut [u8], pos: &mut [usize], s: str) {
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n { gd_push_byte(buf, pos, str_byte(s, i)); i = i + 1usize }
}

fn gd_push_range(buf: &mut [u8], pos: &mut [usize], src: &[u8], a: usize, b: usize) {
  let mut p: usize = a
  while p < b { gd_push_byte(buf, pos, src[p]); p = p + 1usize }
}

fn gd_find_fn(
  src: &[u8], fn_no: &[usize], fn_nl: &[usize], fn_cnt: usize,
  q_off: usize, q_end: usize
) -> i32 {
  let mut k: usize = 0usize
  while k < fn_cnt {
    if g_eq_range(src, q_off, q_end, fn_no[k], fn_no[k] + fn_nl[k]) { return k as i32 }
    k = k + 1usize
  }
  -1i32
}

fn gd_is_line_proven(proven_lines: &[usize], proven_cnt: usize, mir_ln: usize) -> bool {
  let mut i: usize = 0usize
  while i < proven_cnt {
    if proven_lines[i] == mir_ln { return true }
    i = i + 1usize
  }
  false
}

// Check all functions in MIR text for `lin` handles that cross a stopping call (`E_LIN_STOP`)
// or exit without being closed or returned (`E_LIN_OPEN`).
// Returns total count of `E_LIN_STOP` + `E_LIN_OPEN` errors.
pub fn guard_doors_check(
  src: &[u8],
  line_off: &[usize], line_end: &[usize], n_lines: usize,
  proven_call_lines: &[usize], proven_call_cnt: usize,
  out_stop_errs: &mut [usize],
  out_open_errs: &mut [usize]
) -> usize {
  region r {
    let mut fn_no: &mut [usize] = alloc<usize>(GD_MAX_FNS) in r
    let mut fn_nl: &mut [usize] = alloc<usize>(GD_MAX_FNS) in r
    let mut fn_stops_req: &mut [u8] = alloc<u8>(GD_MAX_FNS) in r
    let mut fn_stops_hard: &mut [u8] = alloc<u8>(GD_MAX_FNS) in r
    let mut fn_closes_p0: &mut [u8] = alloc<u8>(GD_MAX_FNS) in r
    let mut fn_req_txt_o: &mut [usize] = alloc<usize>(GD_MAX_FNS) in r
    let mut fn_req_txt_e: &mut [usize] = alloc<usize>(GD_MAX_FNS) in r
    let mut fn_cnt: usize = 0usize

    // Pass 1: collect functions, stopping flags, requires text, and sink-closing behavior.
    let mut li: usize = 0usize
    while li < n_lines && fn_cnt < GD_MAX_FNS {
      let s0: usize = g_skip_ws(src, line_off[li], line_end[li])
      let e0: usize = g_trim_end(src, s0, line_end[li])
      if !g_starts_with(src, s0, e0, "fn ") { li = li + 1usize; continue }
      let lp: usize = g_find_byte(src, s0 + 3usize, e0, 40u8)
      let rp: usize = g_find_str(src, lp, e0, ") ->")
      if lp >= e0 || rp >= e0 { li = li + 1usize; continue }
      let fi: usize = fn_cnt
      fn_no[fi] = s0 + 3usize
      fn_nl[fi] = lp - (s0 + 3usize)
      fn_stops_req[fi] = 0u8
      fn_stops_hard[fi] = 0u8
      fn_closes_p0[fi] = 0u8
      fn_req_txt_o[fi] = 0usize
      fn_req_txt_e[fi] = 0usize

      let mut p0_id: i64 = -1i64
      let mut p0_sink: bool = false
      let pct0: usize = g_find_byte(src, lp + 1usize, rp, 37u8)
      if pct0 < rp {
        p0_id = g_parse_uint_at(src, pct0 + 1usize, rp)
        if g_starts_with(src, g_skip_ws(src, lp + 1usize, rp), rp, "sink ") {
          p0_sink = true
        }
      }

      let mut k: usize = li + 1usize
      while k < n_lines {
        let ls: usize = g_skip_ws(src, line_off[k], line_end[k])
        let le: usize = g_trim_end(src, ls, line_end[k])
        if g_eq_str(src, ls, le, "{") { k = k + 1usize; break }
        if g_starts_with(src, ls, le, "requires ") {
          let q0: usize = g_find_byte(src, ls, le, 34u8)
          let q1: usize = if q0 < le { g_find_byte(src, q0 + 1usize, le, 34u8) } else { le }
          if q0 < q1 && q1 < le {
            fn_req_txt_o[fi] = q0 + 1usize
            fn_req_txt_e[fi] = q1
          }
        }
        k = k + 1usize
      }

      while k < n_lines {
        let ind: usize = g_skip_ws(src, line_off[k], line_end[k]) - line_off[k]
        let ls: usize = g_skip_ws(src, line_off[k], line_end[k])
        let le: usize = g_trim_end(src, ls, line_end[k])
        if ind <= 2usize && g_eq_str(src, ls, le, "}") { break }
        if g_starts_with(src, ls, le, "assert requires ") { fn_stops_req[fi] = 1u8 }
        else if g_starts_with(src, ls, le, "assert ") || g_starts_with(src, ls, le, "trap ") || g_find_str(src, ls, le, "call __phase_std_stop(") < le || g_find_str(src, ls, le, "call stop(") < le {
          fn_stops_hard[fi] = 1u8
        }
        if p0_sink && p0_id >= 0i64 {
          if g_starts_with(src, ls, le, "drop ") || g_starts_with(src, ls, le, "call drop(") || g_starts_with(src, ls, le, "mark spent ") {
            let mut dops: [i64; 4] = [-1i64, -1i64, -1i64, -1i64]
            if g_collect_vals(src, ls, le, &mut dops) >= 1usize && dops[0usize] == p0_id {
              fn_closes_p0[fi] = 1u8
            }
          }
        }
        k = k + 1usize
      }
      fn_cnt = fn_cnt + 1usize
      li = k + 1usize
    }

    // Pass 1b: 1-hop propagation of `fn_stops_hard`.
    let mut li_p: usize = 0usize
    let mut f_cur: i32 = -1i32
    while li_p < n_lines {
      let s0: usize = g_skip_ws(src, line_off[li_p], line_end[li_p])
      let e0: usize = g_trim_end(src, s0, line_end[li_p])
      if g_starts_with(src, s0, e0, "fn ") {
        let lp: usize = g_find_byte(src, s0 + 3usize, e0, 40u8)
        f_cur = if lp < e0 { gd_find_fn(src, fn_no, fn_nl, fn_cnt, s0 + 3usize, lp) } else { -1i32 }
      } else if f_cur >= 0i32 && g_find_str(src, s0, e0, "call ") < e0 {
        let cp: usize = g_find_str(src, s0, e0, "call ") + 5usize
        let lp2: usize = g_find_byte(src, cp, e0, 40u8)
        let cf: i32 = if lp2 < e0 { gd_find_fn(src, fn_no, fn_nl, fn_cnt, cp, lp2) } else { -1i32 }
        if cf >= 0i32 && fn_stops_hard[cf as usize] == 1u8 {
          fn_stops_hard[f_cur as usize] = 1u8
        }
      }
      li_p = li_p + 1usize
    }

    // Pass 2: check every function body for open `lin` handles crossing stopping calls or returns.
    let mut stop_errs: usize = 0usize
    let mut open_errs: usize = 0usize

    let mut lin_open: &mut [u8] = alloc<u8>(G_MAX_VALS) in r
    let mut lin_is_param: &mut [u8] = alloc<u8>(G_MAX_VALS) in r
    let mut lin_name_o: &mut [usize] = alloc<usize>(G_MAX_VALS) in r
    let mut lin_name_e: &mut [usize] = alloc<usize>(G_MAX_VALS) in r
    let mut lin_line: &mut [usize] = alloc<usize>(G_MAX_VALS) in r
    let mut lin_root: &mut [i64] = alloc<i64>(G_MAX_VALS) in r
    let mut fix_buf: &mut [u8] = alloc<u8>(512usize) in r
    let mut fix_pos: &mut [usize] = alloc<usize>(1usize) in r

    let mut li2: usize = 0usize
    while li2 < n_lines {
      let f_s: usize = g_skip_ws(src, line_off[li2], line_end[li2])
      let f_e: usize = g_trim_end(src, f_s, line_end[li2])
      if !g_starts_with(src, f_s, f_e, "fn ") { li2 = li2 + 1usize; continue }
      let first: usize = li2
      let lp_f: usize = g_find_byte(src, f_s + 3usize, f_e, 40u8)
      let cur_fid: i32 = if lp_f < f_e { gd_find_fn(src, fn_no, fn_nl, fn_cnt, f_s + 3usize, lp_f) } else { -1i32 }

      let mut last_ln: usize = first + 1usize
      while last_ln < n_lines {
        let ind: usize = g_skip_ws(src, line_off[last_ln], line_end[last_ln]) - line_off[last_ln]
        let ts: usize = g_skip_ws(src, line_off[last_ln], line_end[last_ln])
        let te: usize = g_trim_end(src, ts, line_end[last_ln])
        if ind <= 2usize && g_eq_str(src, ts, te, "}") { break }
        last_ln = last_ln + 1usize
      }
      let f_len: usize = last_ln - first

      let mut z: usize = 0usize
      while z < G_MAX_VALS {
        lin_open[z] = 0u8
        lin_is_param[z] = 0u8
        lin_name_o[z] = 0usize
        lin_name_e[z] = 0usize
        lin_line[z] = 0usize
        lin_root[z] = z as i64
        z = z + 1usize
      }

      // Record parameter IDs so `mark lin %0` in a sink helper like `close(d)` uses its param name.
      let rp_f: usize = g_find_str(src, lp_f, f_e, ") ->")
      if lp_f < rp_f {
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
              lin_is_param[pid as usize] = 1u8
              let q0: usize = g_find_byte(src, pct, pe, 34u8)
              let q1: usize = if q0 < pe { g_find_byte(src, q0 + 1usize, pe, 34u8) } else { pe }
              if q0 < q1 && q1 < pe {
                lin_name_o[pid as usize] = q0 + 1usize
                lin_name_e[pid as usize] = q1
              }
            }
          }
          pp = if pe < rp_f { pe + 1usize } else { rp_f }
        }
      }

      let mut j: usize = 1usize
      while j < f_len {
        let ls: usize = g_skip_ws(src, line_off[first + j], line_end[first + j])
        let le: usize = g_trim_end(src, ls, line_end[first + j])
        if ls >= le { j = j + 1usize; continue }
        let mir_ln: usize = first + j + 1usize
        let eq: usize = g_find_str(src, ls, le, " = ")
        let has_d: bool = src[ls] == 37u8 && eq < le
        let d_id: i64 = if has_d { g_parse_uint_at(src, ls + 1usize, eq) } else { -1i64 }
        let body_s: usize = if has_d { g_skip_ws(src, eq + 3usize, le) } else { ls }
        let we: usize = g_word_end(src, body_s, le)
        let mut ops: [i64; 16] = [-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64,-1i64]
        let n_ops: usize = g_collect_vals(src, body_s, le, &mut ops)

        if g_eq_str(src, body_s, we, "field_get") && n_ops >= 1usize {
          let fhv: i64 = ops[0usize]
          if fhv >= 0i64 && (fhv as usize) < G_MAX_VALS && lin_open[fhv as usize] == 1u8 {
            let mut fnb: [usize; 2] = [0usize, 0usize]
            if g_parse_src_name(src, ls, le, &mut fnb) {
              lin_name_o[fhv as usize] = fnb[0usize]
              lin_name_e[fhv as usize] = fnb[1usize]
            }
          }
        }
        if g_starts_with(src, body_s, le, "mark lin ") && n_ops >= 1usize {
          let hv: i64 = ops[0usize]
          if hv >= 0i64 && (hv as usize) < G_MAX_VALS {
            let hu: usize = hv as usize
            lin_open[hu] = 1u8
            lin_line[hu] = g_parse_src_line(src, ls, le, mir_ln)
            let mut nb: [usize; 2] = [0usize, 0usize]
            if g_parse_src_name(src, ls, le, &mut nb) {
              lin_name_o[hu] = nb[0usize]
              lin_name_e[hu] = nb[1usize]
            } else if lin_name_e[hu] == 0usize {
              // Fallback: check the defining `%hv = ...` line for `@line:col name`.
              let mut pk: usize = j
              while pk > 1usize {
                pk = pk - 1usize
                let pls: usize = g_skip_ws(src, line_off[first + pk], line_end[first + pk])
                let ple: usize = g_trim_end(src, pls, line_end[first + pk])
                let peq: usize = g_find_str(src, pls, ple, " = ")
                if peq < ple && pls < ple && src[pls] == 37u8 && g_parse_uint_at(src, pls + 1usize, peq) == hv {
                  if g_parse_src_name(src, pls, ple, &mut nb) {
                    lin_name_o[hu] = nb[0usize]
                    lin_name_e[hu] = nb[1usize]
                  }
                  break
                }
              }
            }
          }
        } else if g_eq_str(src, body_s, we, "copy") && has_d && n_ops >= 1usize {
          let sv: i64 = ops[0usize]
          if sv >= 0i64 && d_id >= 0i64 && (sv as usize) < G_MAX_VALS && (d_id as usize) < G_MAX_VALS {
            if lin_open[sv as usize] == 1u8 {
              lin_open[d_id as usize] = 1u8
              lin_open[sv as usize] = 0u8
              lin_name_o[d_id as usize] = lin_name_o[sv as usize]
              lin_name_e[d_id as usize] = lin_name_e[sv as usize]
              lin_line[d_id as usize] = lin_line[sv as usize]
            }
          }
        } else if (g_eq_str(src, body_s, we, "drop") || g_starts_with(src, body_s, le, "mark spent ")) && n_ops >= 1usize {
          let dv: i64 = ops[0usize]
          if dv >= 0i64 && (dv as usize) < G_MAX_VALS { lin_open[dv as usize] = 0u8 }
        } else if g_eq_str(src, body_s, we, "return") {
          // Returning an open `lin` handle transfers ownership cleanly.
          if n_ops >= 1usize && ops[0usize] >= 0i64 && (ops[0usize] as usize) < G_MAX_VALS {
            lin_open[ops[0usize] as usize] = 0u8
          }
          // Any remaining open `lin` handle leaks on this exit path!
          let mut hk: usize = 0usize
          while hk < G_MAX_VALS {
            if lin_open[hk] == 1u8 {
              open_errs = open_errs + 1usize
              fix_pos[0usize] = 0usize
              gd_push_str(fix_buf, fix_pos, "close linear handle before returning")
              let no: usize = lin_name_o[hk]
              let ne: usize = lin_name_e[hk]
              let src_ln: usize = g_parse_src_line(src, ls, le, mir_ln)
              if no < ne {
                g_emit_finding_bytes(FC_LIN_OPEN, src_ln, src, no, ne, 1i32, fix_buf, fix_pos[0usize])
              } else {
                g_emit_finding_bytes(FC_LIN_OPEN, src_ln, src, f_s + 3usize, lp_f, 1i32, fix_buf, fix_pos[0usize])
              }
            }
            hk = hk + 1usize
          }
        } else if g_eq_str(src, body_s, we, "call") {
          let lp_c: usize = g_find_byte(src, body_s + 5usize, le, 40u8)
          let cfid: i32 = if lp_c < le { gd_find_fn(src, fn_no, fn_nl, fn_cnt, body_s + 5usize, lp_c) } else { -1i32 }
          let is_drop_call: bool = g_starts_with(src, body_s, le, "call drop(")
          if is_drop_call && n_ops >= 1usize && ops[0usize] >= 0i64 && (ops[0usize] as usize) < G_MAX_VALS {
            lin_open[ops[0usize] as usize] = 0u8
          } else if cfid >= 0i32 {
            let cfu: usize = cfid as usize
            // Does this call close arg 0?
            if fn_closes_p0[cfu] == 1u8 && n_ops >= 1usize && ops[0usize] >= 0i64 && (ops[0usize] as usize) < G_MAX_VALS {
              lin_open[ops[0usize] as usize] = 0u8
            } else {
              // Skip if callee is inside a sink closer function itself closing its own param.
              let in_self_close: bool = cur_fid >= 0i32 && fn_closes_p0[cur_fid as usize] == 1u8
              let req_can_stop: bool = fn_stops_req[cfu] == 1u8 && !gd_is_line_proven(proven_call_lines, proven_call_cnt, mir_ln)
              let hard_can_stop: bool = fn_stops_hard[cfu] == 1u8
              if !in_self_close && (req_can_stop || hard_can_stop) {
                // Report E_LIN_STOP for every open `lin` handle!
                let mut hk: usize = 0usize
                while hk < G_MAX_VALS {
                  if lin_open[hk] == 1u8 {
                    stop_errs = stop_errs + 1usize
                    let src_ln: usize = g_parse_src_line(src, ls, le, mir_ln)
                    fix_pos[0usize] = 0usize
                    gd_push_str(fix_buf, fix_pos, "call `")
                    gd_push_range(fix_buf, fix_pos, src, body_s + 5usize, lp_c)
                    gd_push_str(fix_buf, fix_pos, "` can stop while `")
                    if lin_name_o[hk] < lin_name_e[hk] {
                      gd_push_range(fix_buf, fix_pos, src, lin_name_o[hk], lin_name_e[hk])
                    } else {
                      gd_push_str(fix_buf, fix_pos, "lin")
                    }
                    gd_push_str(fix_buf, fix_pos, "` is open; guard with `if ")
                    if fn_req_txt_o[cfu] < fn_req_txt_e[cfu] {
                      gd_push_range(fix_buf, fix_pos, src, fn_req_txt_o[cfu], fn_req_txt_e[cfu])
                    } else {
                      gd_push_str(fix_buf, fix_pos, "condition holds")
                    }
                    gd_push_str(fix_buf, fix_pos, "` or close first")
                    g_emit_finding_bytes(FC_LIN_STOP, src_ln, src, body_s + 5usize, lp_c, 1i32, fix_buf, fix_pos[0usize])
                  }
                  hk = hk + 1usize
                }
              }
            }
          }
        }
        j = j + 1usize
      }
      li2 = last_ln + 1usize
    }

    out_stop_errs[0usize] = stop_errs
    out_open_errs[0usize] = open_errs
    stop_errs + open_errs
  }
}
