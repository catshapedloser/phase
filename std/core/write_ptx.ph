// std/core/write_ptx.ph: Pure safe Phase MIR -> NVIDIA PTX 7.0 (sm_70) emitter.
// Zero unsafe, zero extern "C", zero raw pointers, zero kernel-specific hacks.
// Built directly on std::core::steps::parse_steps.
//
// Emits 1D compute kernels matching the runtime/phase_gpu_cuda.ph C ABI:
//   .visible .entry <name>(.param .u64 _p0, ..., .param .u32 _len)

use std::core::steps::{
  ST_OK, steps_err_msg, parse_steps,
  SK_FN_ATTR, SK_FN_SIG, SK_FN_OPEN, SK_CLOSE_BRACE, SK_BLOCK_HDR,
  SK_CONST_UNIT, SK_CONST_BOOL, SK_CONST_INT, SK_CONST_UINT, SK_CONST_FLOAT,
  SK_COPY, SK_PHI, SK_SELECT,
  SK_BINOP, SK_UNOP, SK_CAST, SK_FIELD_GET, SK_INDEX_GET, SK_INDEX_SET,
  SK_SLOT_ALLOC, SK_LOAD, SK_STORE,
  SK_PAR_FOR, SK_GOTO, SK_BRANCH, SK_RETURN
};

const PX_MAX_TEXT: usize = 524288usize
const PX_MAX_TYPES: usize = 4096usize
const PX_MAX_STEPS: usize = 16384usize
const PX_MAX_FNS: usize = 256usize
const PX_MAX_PARAMS: usize = 16usize
const PX_MAX_VARS: usize = 512usize

const PT_ERR: i32 = 0i32
const PT_UNIT: i32 = 1i32
const PT_BOOL: i32 = 2i32
const PT_I32: i32 = 3i32
const PT_U32: i32 = 4i32
const PT_I64: i32 = 5i32
const PT_U64: i32 = 6i32
const PT_F32: i32 = 7i32
const PT_SLICE_IMM: i32 = 8i32
const PT_SLICE_MUT: i32 = 9i32
const PT_SLICE_IMM_U32: i32 = 10i32
const PT_SLICE_MUT_U32: i32 = 11i32
const PT_SLICE_IMM_I32: i32 = 12i32
const PT_SLICE_MUT_I32: i32 = 13i32

fn px_is_slice(ty: i32) -> bool {
  ty >= PT_SLICE_IMM && ty <= PT_SLICE_MUT_I32
}

fn px_slice_elem_ty(ty: i32) -> i32 {
  if ty == PT_SLICE_IMM_U32 || ty == PT_SLICE_MUT_U32 { return PT_U32 }
  if ty == PT_SLICE_IMM_I32 || ty == PT_SLICE_MUT_I32 { return PT_I32 }
  PT_F32
}

fn px_is_digit(b: u8) -> bool { b >= 48u8 && b <= 57u8 }
fn px_is_ws(b: u8) -> bool { b == 32u8 || b == 9u8 }

fn px_skip_ws(s: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && px_is_ws(s[p]) { p += 1usize }
  p
}

fn px_eq_lit(s: &[u8], off: usize, end: usize, lit: str) -> bool {
  let lb: &[u8] = lit.as_bytes()
  if end < off || end - off != lb.len { return false }
  let mut i: usize = 0usize
  while i < lb.len {
    if off + i >= s.len || s[off + i] != lb[i] { return false }
    i += 1usize
  }
  true
}

fn px_eq_slice(s: &[u8], off: usize, end: usize, want: &[u8]) -> bool {
  if end < off || end - off != want.len { return false }
  let mut i: usize = 0usize
  while i < want.len {
    if off + i >= s.len || s[off + i] != want[i] { return false }
    i += 1usize
  }
  true
}

fn px_put_byte(out: &mut [u8], pos: &mut [usize], b: u8) -> bool {
  if pos.len < 2usize { return false }
  let p: usize = pos[0usize]
  if p >= out.len {
    pos[1usize] = 1usize
    return false
  }
  out[p] = b
  pos[0usize] = p + 1usize
  true
}

fn px_put_str(out: &mut [u8], pos: &mut [usize], s: str) -> bool {
  let sb: &[u8] = s.as_bytes()
  let mut i: usize = 0usize
  while i < sb.len {
    if !px_put_byte(out, pos, sb[i]) { return false }
    i += 1usize
  }
  true
}

fn px_put_range(out: &mut [u8], pos: &mut [usize], src: &[u8], off: usize, end: usize) -> bool {
  let mut i: usize = off
  while i < end && i < src.len {
    if !px_put_byte(out, pos, src[i]) { return false }
    i += 1usize
  }
  true
}

fn px_put_u64(out: &mut [u8], pos: &mut [usize], val: u64) -> bool {
  let mut digs: [u8; 24] = [0u8; 24]
  let mut n: usize = 0usize
  let mut v: u64 = val
  if v == 0u64 {
    return px_put_byte(out, pos, 48u8)
  }
  while v > 0u64 && n < 24usize {
    digs[n] = (48u64 + (v % 10u64)) as u8
    v = v / 10u64
    n += 1usize
  }
  while n > 0usize {
    n -= 1usize
    if !px_put_byte(out, pos, digs[n]) { return false }
  }
  true
}

fn px_put_hex8(out: &mut [u8], pos: &mut [usize], bits: u32) -> bool {
  let hex: &[u8] = "0123456789abcdef".as_bytes()
  let mut shift: u32 = 28u32
  let mut i: usize = 0usize
  while i < 8usize {
    let nib: usize = ((bits >> shift) & 15u32) as usize
    if nib < hex.len {
      if !px_put_byte(out, pos, hex[nib]) { return false }
    }
    if shift >= 4u32 { shift -= 4u32 }
    i += 1usize
  }
  true
}

fn px_set_err(err_buf: &mut [u8], msg: str) -> i64 {
  let mb: &[u8] = msg.as_bytes()
  let mut i: usize = 0usize
  while i < mb.len && i + 1usize < err_buf.len {
    err_buf[i] = mb[i]
    i += 1usize
  }
  if err_buf.len > 0usize {
    let z: usize = if i < err_buf.len { i } else { err_buf.len - 1usize }
    err_buf[z] = 0u8
  }
  -1i64
}

fn px_parse_uint(s: &[u8], off: usize, end: usize) -> i32 {
  let mut p: usize = off
  if p >= end || p >= s.len || !px_is_digit(s[p]) { return -1i32 }
  let mut acc: i64 = 0i64
  while p < end && p < s.len && px_is_digit(s[p]) {
    acc = acc * 10i64 + ((s[p] - 48u8) as i64)
    if acc > 2147483647i64 { return -1i32 }
    p += 1usize
  }
  acc as i32
}

fn px_find_after_eq(s: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && p < s.len {
    if s[p] == 61u8 { return px_skip_ws(s, p + 1usize, end) }
    p += 1usize
  }
  end
}

fn px_parse_f64_dec(s: &[u8], off: usize, end: usize) -> f64 {
  let mut p: usize = off
  let mut neg: bool = false
  if p < end && p < s.len && s[p] == 45u8 {
    neg = true
    p += 1usize
  }
  let mut val: f64 = 0.0
  while p < end && p < s.len && px_is_digit(s[p]) {
    val = val * 10.0 + ((s[p] - 48u8) as f64)
    p += 1usize
  }
  if p < end && p < s.len && s[p] == 46u8 {
    p += 1usize
    let mut scale: f64 = 0.1
    while p < end && p < s.len && px_is_digit(s[p]) {
      val = val + ((s[p] - 48u8) as f64) * scale
      scale = scale * 0.1
      p += 1usize
    }
  }
  if p < end && p < s.len && (s[p] == 101u8 || s[p] == 69u8) {
    p += 1usize
    let mut eneg: bool = false
    if p < end && p < s.len && s[p] == 45u8 { eneg = true; p += 1usize }
    else if p < end && p < s.len && s[p] == 43u8 { p += 1usize }
    let mut exp: i32 = 0i32
    while p < end && p < s.len && px_is_digit(s[p]) {
      exp = exp * 10i32 + ((s[p] - 48u8) as i32)
      p += 1usize
    }
    let mut e: i32 = 0i32
    while e < exp && e < 40i32 {
      if eneg { val = val * 0.1 } else { val = val * 10.0 }
      e += 1i32
    }
  }
  if neg { -val } else { val }
}

fn px_f32_to_bits(x: f64) -> u32 {
  if x == 0.0 {
    if (1.0 / x) < 0.0 { return 0x80000000u32 }
    return 0u32
  }
  if x != x { return 0x7FC00000u32 }
  let mut sign: u32 = 0u32
  let mut v: f64 = x
  if v < 0.0 {
    sign = 0x80000000u32
    v = -v
  }
  if v > 3.4028234663852886e38 { return sign | 0x7F800000u32 }
  let mut exp: i32 = 127i32
  while v >= 2.0 && exp < 255i32 {
    v = v * 0.5
    exp += 1i32
  }
  while v < 1.0 && exp > 0i32 {
    v = v * 2.0
    exp -= 1i32
  }
  if exp == 0i32 {
    let sub: f64 = v * 4194304.0
    let mut sm: u32 = sub as u32
    if sm > 0x007FFFFFu32 { sm = 0x007FFFFFu32 }
    return sign | sm
  }
  let frac: f64 = (v - 1.0) * 8388608.0
  let mut mant: u32 = frac as u32
  let rem: f64 = frac - (mant as f64)
  if rem > 0.5 || (rem == 0.5 && (mant & 1u32) != 0u32) {
    mant = mant + 1u32
    if mant >= 8388608u32 {
      mant = 0u32
      exp += 1i32
    }
  }
  if exp >= 255i32 { return sign | 0x7F800000u32 }
  sign | ((exp as u32) << 23u32) | (mant & 0x007FFFFFu32)
}

fn px_parse_type(s: &[u8], off: usize, end: usize) -> i32 {
  let mut a: usize = px_skip_ws(s, off, end)
  let mut b: usize = end
  while b > a && px_is_ws(s[b - 1usize]) { b -= 1usize }
  if px_eq_lit(s, a, b, "()") { return PT_UNIT }
  if px_eq_lit(s, a, b, "bool") { return PT_BOOL }
  if px_eq_lit(s, a, b, "i32") { return PT_I32 }
  if px_eq_lit(s, a, b, "u32") { return PT_U32 }
  if px_eq_lit(s, a, b, "i64") { return PT_I64 }
  if px_eq_lit(s, a, b, "u64") || px_eq_lit(s, a, b, "usize") { return PT_U64 }
  if px_eq_lit(s, a, b, "f32") { return PT_F32 }
  if px_eq_lit(s, a, b, "&[f32]") { return PT_SLICE_IMM }
  if px_eq_lit(s, a, b, "&mut [f32]") { return PT_SLICE_MUT }
  if px_eq_lit(s, a, b, "&[u32]") { return PT_SLICE_IMM_U32 }
  if px_eq_lit(s, a, b, "&mut [u32]") { return PT_SLICE_MUT_U32 }
  if px_eq_lit(s, a, b, "&[i32]") { return PT_SLICE_IMM_I32 }
  if px_eq_lit(s, a, b, "&mut [i32]") { return PT_SLICE_MUT_I32 }
  PT_ERR
}

fn px_put_reg(out: &mut [u8], pos: &mut [usize], vid: i32, ty: i32) -> bool {
  if ty == PT_BOOL {
    if !px_put_str(out, pos, "%pp") { return false }
  } else if ty == PT_I32 || ty == PT_U32 {
    if !px_put_str(out, pos, "%r") { return false }
  } else if ty == PT_F32 {
    if !px_put_str(out, pos, "%f") { return false }
  } else {
    if !px_put_str(out, pos, "%rd") { return false }
  }
  px_put_u64(out, pos, vid as u64)
}

fn px_ptx_type_suffix(ty: i32) -> str {
  if ty == PT_I32 { "s32" }
  else if ty == PT_U32 { "u32" }
  else if ty == PT_I64 { "s64" }
  else if ty == PT_U64 { "u64" }
  else if ty == PT_F32 { "f32" }
  else { "u64" }
}

fn px_strip_meta(s: &[u8], off: usize, end: usize) -> usize {
  let mut p: usize = off
  while p < end && p < s.len {
    if s[p] == 64u8 {
      let mut q: usize = p
      while q > off && px_is_ws(s[q - 1usize]) { q -= 1usize }
      return q
    }
    p += 1usize
  }
  let mut q: usize = end
  while q > off && q <= s.len && px_is_ws(s[q - 1usize]) { q -= 1usize }
  q
}

pub fn emit_ptx_from_mir(
  mir_src: &[u8],
  fn_filter: &[u8],
  out_buf: &mut [u8],
  err_buf: &mut [u8]
) -> i64 {
  region r {
    let mut text_buf = alloc<u8>(PX_MAX_TEXT) in r
    let mut type_kind = alloc<i32>(PX_MAX_TYPES) in r
    let mut type_a = alloc<i32>(PX_MAX_TYPES) in r
    let mut type_b = alloc<i32>(PX_MAX_TYPES) in r
    let mut type_c = alloc<i32>(PX_MAX_TYPES) in r
    let mut step_kind = alloc<i32>(PX_MAX_STEPS) in r
    let mut step_dest = alloc<i32>(PX_MAX_STEPS) in r
    let mut step_type = alloc<i32>(PX_MAX_STEPS) in r
    let mut step_fn = alloc<i32>(PX_MAX_STEPS) in r
    let mut step_block = alloc<i32>(PX_MAX_STEPS) in r
    let mut step_a = alloc<i32>(PX_MAX_STEPS) in r
    let mut step_b = alloc<i32>(PX_MAX_STEPS) in r
    let mut step_c = alloc<i32>(PX_MAX_STEPS) in r
    let mut step_d = alloc<i32>(PX_MAX_STEPS) in r
    let mut step_i64 = alloc<i64>(PX_MAX_STEPS) in r
    let mut step_u64 = alloc<u64>(PX_MAX_STEPS) in r
    let mut step_flags = alloc<i32>(PX_MAX_STEPS) in r
    let mut counts: [usize; 14] = [0usize; 14]

    let prc: i32 = parse_steps(
      mir_src, text_buf,
      type_kind, type_a, type_b, type_c,
      step_kind, step_dest, step_type,
      step_fn, step_block, step_a, step_b,
      step_c, step_d, step_i64, step_u64,
      step_flags, &mut counts
    )
    if prc != ST_OK {
      return px_set_err(err_buf, steps_err_msg(prc))
    }

    let n_steps: usize = counts[4usize]
    // Find target #gpu function
    let mut fn_idx: usize = n_steps
    let mut fn_end: usize = n_steps
    let mut kname_off: usize = 0usize
    let mut kname_end: usize = 0usize
    let mut next_is_gpu: bool = false

    let mut si: usize = 0usize
    while si < n_steps {
      let sk: i32 = step_kind[si]
      let ls: usize = step_a[si] as usize
      let lb: usize = ls + (step_b[si] as usize)
      if sk == SK_FN_ATTR {
        let as0: usize = px_skip_ws(text_buf, ls, lb)
        let mut ae0: usize = lb
        while ae0 > as0 && px_is_ws(text_buf[ae0 - 1usize]) { ae0 -= 1usize }
        if (ae0 - as0) >= 4usize && px_eq_lit(text_buf, as0, as0 + 4usize, "#gpu") && ((ae0 - as0) == 4usize || px_is_ws(text_buf[as0 + 4usize])) {
          next_is_gpu = true
        }
      } else if sk == SK_FN_SIG {
        let is_gpu: bool = next_is_gpu
        next_is_gpu = false
        if is_gpu {
          // Parse "fn <name>("
          let fs0: usize = px_skip_ws(text_buf, ls, lb)
          let mut p: usize = px_skip_ws(text_buf, fs0 + 2usize, lb)
          let ns: usize = p
          while p < lb && text_buf[p] != 40u8 && !px_is_ws(text_buf[p]) { p += 1usize }
          let ne: usize = p
          if fn_filter.len == 0usize || px_eq_slice(text_buf, ns, ne, fn_filter) {
            fn_idx = si
            kname_off = ns
            kname_end = ne
            // Find closing brace
            let mut ei: usize = si + 1usize
            while ei < n_steps && step_kind[ei] != SK_CLOSE_BRACE { ei += 1usize }
            fn_end = ei
            break
          }
        }
      }
      si += 1usize
    }

    if fn_idx >= n_steps {
      return px_set_err(err_buf, "write_ptx: no matching #gpu kernel found")
    }

    // Check if the #gpu kernel uses `par_for %lo..%hi callee(...)`; if so, lower the callee body
    // with param 0 (%0: u64) bound to _gid and params 1..N as the slice buffers.
    let mut is_par_for_kernel: bool = false
    let mut pfi: usize = fn_idx + 1usize
    while pfi < fn_end {
      if step_kind[pfi] == SK_PAR_FOR {
        let rls: usize = step_a[pfi] as usize
        let rlb: usize = rls + (step_b[pfi] as usize)
        let mut p: usize = px_skip_ws(text_buf, rls, rlb)
        // skip "par_for"
        while p < rlb && !px_is_ws(text_buf[p]) { p += 1usize }
        p = px_skip_ws(text_buf, p, rlb)
        // skip "%lo..%hi"
        while p < rlb && !px_is_ws(text_buf[p]) { p += 1usize }
        p = px_skip_ws(text_buf, p, rlb)
        let cs: usize = p
        while p < rlb && text_buf[p] != 40u8 && !px_is_ws(text_buf[p]) { p += 1usize }
        let ce: usize = p
        if ce > cs {
          // Find callee SK_FN_SIG
          let mut ci: usize = 0usize
          while ci < n_steps {
            if step_kind[ci] == SK_FN_SIG {
              let cls: usize = step_a[ci] as usize
              let clb: usize = cls + (step_b[ci] as usize)
              let cfs: usize = px_skip_ws(text_buf, cls, clb)
              let mut cp2: usize = px_skip_ws(text_buf, cfs + 2usize, clb)
              let cns: usize = cp2
              while cp2 < clb && text_buf[cp2] != 40u8 && !px_is_ws(text_buf[cp2]) { cp2 += 1usize }
              let cne: usize = cp2
              if (cne - cns) == (ce - cs) {
                let mut eqc: bool = true
                let mut ck: usize = 0usize
                while ck < (ce - cs) {
                  if text_buf[cns + ck] != text_buf[cs + ck] { eqc = false; break }
                  ck += 1usize
                }
                if eqc {
                  fn_idx = ci
                  let mut cei: usize = ci + 1usize
                  while cei < n_steps && step_kind[cei] != SK_CLOSE_BRACE { cei += 1usize }
                  fn_end = cei
                  is_par_for_kernel = true
                  break
                }
              }
            }
            ci += 1usize
          }
        }
        break
      }
      pfi += 1usize
    }

    // Parse parameter list from SK_FN_SIG line
    let sig_s: usize = step_a[fn_idx] as usize
    let sig_e: usize = sig_s + (step_b[fn_idx] as usize)
    let mut lp: usize = sig_s
    while lp < sig_e && text_buf[lp] != 40u8 { lp += 1usize }
    let mut rp: usize = lp
    while rp < sig_e && text_buf[rp] != 41u8 { rp += 1usize }

    let mut var_ty: [i32; 512] = [0i32; 512]
    let mut param_vids: [i32; 16] = [0i32; 16]
    let mut n_params: usize = 0usize
    let mut max_vid: i32 = 0i32
    let mut gid_vid: i32 = -1i32
    let mut raw_param_idx: usize = 0usize

    let mut pp: usize = lp + 1usize
    while pp < rp {
      pp = px_skip_ws(text_buf, pp, rp)
      if pp >= rp { break }
      let mut seg_e: usize = pp
      while seg_e < rp && text_buf[seg_e] != 44u8 { seg_e += 1usize }
      // Find "%<id>" and ": <type>"
      let mut vp: usize = pp
      while vp < seg_e && text_buf[vp] != 37u8 { vp += 1usize }
      let vid: i32 = px_parse_uint(text_buf, vp + 1usize, seg_e)
      let mut cp: usize = vp
      while cp < seg_e && text_buf[cp] != 58u8 { cp += 1usize }
      let pty: i32 = px_parse_type(text_buf, cp + 1usize, seg_e)
      if is_par_for_kernel && raw_param_idx == 0usize && (pty == PT_U64 || pty == PT_I64) && vid >= 0i32 && (vid as usize) < PX_MAX_VARS {
        gid_vid = vid
        var_ty[vid as usize] = pty
        if vid >= max_vid { max_vid = vid + 1i32 }
        raw_param_idx += 1usize
        pp = seg_e + 1usize
        continue
      }
      let is_slice_p: bool = px_is_slice(pty)
      let is_scalar_p: bool = (pty == PT_U64 || pty == PT_I64 || pty == PT_U32 || pty == PT_I32 || pty == PT_F32)
      if vid < 0i32 || (vid as usize) >= PX_MAX_VARS || (!is_slice_p && !is_scalar_p) {
        return px_set_err(err_buf, "write_ptx: unsupported #gpu kernel param type")
      }
      if n_params >= PX_MAX_PARAMS {
        return px_set_err(err_buf, "write_ptx: too many #gpu params (max 16)")
      }
      param_vids[n_params] = vid
      var_ty[vid as usize] = pty
      if vid >= max_vid { max_vid = vid + 1i32 }
      n_params += 1usize
      raw_param_idx += 1usize
      pp = seg_e + 1usize
    }
    if n_params == 0usize {
      return px_set_err(err_buf, "write_ptx: #gpu kernel requires at least 1 slice param")
    }

    // First pass over steps: record variable types and detect 1D grid loop (bb1 phi -> bb2 body -> bb3 latch -> bb4 exit)
    let mut hdr_bb: i32 = -1i32
    let mut body_bb: i32 = -1i32
    let mut latch_bb: i32 = -1i32
    let mut exit_bb: i32 = -1i32
    let mut cur_bb: i32 = -1i32
    let mut phi_pred: [i32; 64] = [-1i32; 64]
    let mut phi_dest: [i32; 64] = [-1i32; 64]
    let mut phi_val: [i32; 64] = [-1i32; 64]
    let mut phi_ty: [i32; 64] = [0i32; 64]
    let mut n_phi_copies: usize = 0usize

    let mut ti: usize = fn_idx + 1usize
    while ti < fn_end {
      let sk: i32 = step_kind[ti]
      let raw_ls: usize = step_a[ti] as usize
      let raw_lb: usize = raw_ls + (step_b[ti] as usize)
      let ls: usize = px_skip_ws(text_buf, raw_ls, raw_lb)
      let lb: usize = px_strip_meta(text_buf, ls, raw_lb)
      if sk == SK_BLOCK_HDR {
        cur_bb = px_parse_uint(text_buf, ls + 2usize, lb)
      } else {
        let dv: i32 = step_dest[ti]
        if dv >= 0i32 && (dv as usize) < PX_MAX_VARS {
          let mut cp: usize = ls
          while cp < lb && text_buf[cp] != 58u8 { cp += 1usize }
          let mut ep: usize = cp
          while ep < lb && text_buf[ep] != 61u8 { ep += 1usize }
          let mut dty: i32 = px_parse_type(text_buf, cp + 1usize, ep)
          if sk == SK_SLOT_ALLOC {
            let srhs: usize = px_find_after_eq(text_buf, ls, lb)
            if srhs + 10usize < lb {
              dty = px_parse_type(text_buf, srhs + 10usize, lb)
            }
          }
          if dty != PT_ERR {
            var_ty[dv as usize] = dty
            if dv >= max_vid { max_vid = dv + 1i32 }
          }
          if sk == SK_PHI && cur_bb >= 0i32 {
            if gid_vid < 0i32 {
              gid_vid = dv
              hdr_bb = cur_bb
            } else {
              // Non-header SSA phi: record incoming [bbP: %V] edge copies for phi destruction
              let mut p: usize = px_find_after_eq(text_buf, ls, lb)
              while p < lb && text_buf[p] != 91u8 { p += 1usize }
              if p < lb && text_buf[p] == 91u8 { p += 1usize }
              while p < lb && text_buf[p] != 93u8 {
                p = px_skip_ws(text_buf, p, lb)
                if p + 2usize < lb && text_buf[p] == 98u8 && text_buf[p + 1usize] == 98u8 {
                  let pbb: i32 = px_parse_uint(text_buf, p + 2usize, lb)
                  while p < lb && text_buf[p] != 58u8 && text_buf[p] != 93u8 { p += 1usize }
                  if p < lb && text_buf[p] == 58u8 { p += 1usize }
                  p = px_skip_ws(text_buf, p, lb)
                  if p + 1usize < lb && text_buf[p] == 37u8 {
                    let pv: i32 = px_parse_uint(text_buf, p + 1usize, lb)
                    if pbb >= 0i32 && pv >= 0i32 && n_phi_copies < 64usize {
                      phi_pred[n_phi_copies] = pbb
                      phi_dest[n_phi_copies] = dv
                      phi_val[n_phi_copies] = pv
                      phi_ty[n_phi_copies] = dty
                      n_phi_copies += 1usize
                    }
                  }
                }
                while p < lb && text_buf[p] != 44u8 && text_buf[p] != 93u8 { p += 1usize }
                if p < lb && text_buf[p] == 44u8 { p += 1usize }
              }
            }
          }
        } else if sk == SK_BRANCH && cur_bb == hdr_bb && hdr_bb >= 0i32 {
          // branch %cond, bbT, bbF
          let mut p: usize = ls + 6usize
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = px_skip_ws(text_buf, p + 1usize, lb)
          if p + 2usize < lb { body_bb = px_parse_uint(text_buf, p + 2usize, lb) }
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = px_skip_ws(text_buf, p + 1usize, lb)
          if p + 2usize < lb { exit_bb = px_parse_uint(text_buf, p + 2usize, lb) }
        } else if sk == SK_GOTO && cur_bb >= 0i32 && hdr_bb >= 0i32 {
          let mut p: usize = px_skip_ws(text_buf, ls + 4usize, lb)
          if p + 2usize < lb {
            let tgt: i32 = px_parse_uint(text_buf, p + 2usize, lb)
            if tgt == hdr_bb && cur_bb != 0i32 {
              latch_bb = cur_bb
            }
          }
        }
      }
      ti += 1usize
    }

    if max_vid < 1i32 { max_vid = 1i32 }
    let mut pos: [usize; 2] = [0usize; 2]

    // Emit PTX 7.0 header & entry signature
    let _ = px_put_str(out_buf, &mut pos, ".version 7.0\n.target sm_70\n.address_size 64\n\n.visible .entry ")
    let _ = px_put_range(out_buf, &mut pos, text_buf, kname_off, kname_end)
    let _ = px_put_str(out_buf, &mut pos, "(\n")
    let mut pi: usize = 0usize
    while pi < n_params {
      let pty: i32 = var_ty[param_vids[pi] as usize]
      let _ = px_put_str(out_buf, &mut pos, "  .param .")
      if px_is_slice(pty) {
        let _ = px_put_str(out_buf, &mut pos, "u64")
      } else {
        let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(pty))
      }
      let _ = px_put_str(out_buf, &mut pos, " _p")
      let _ = px_put_u64(out_buf, &mut pos, pi as u64)
      let _ = px_put_str(out_buf, &mut pos, ",\n")
      pi += 1usize
    }
    let _ = px_put_str(out_buf, &mut pos, "  .param .u32 _len\n)\n{\n")

    // Register declarations
    let _ = px_put_str(out_buf, &mut pos, "  .reg .pred %pp<")
    let _ = px_put_u64(out_buf, &mut pos, (max_vid + 1i32) as u64)
    let _ = px_put_str(out_buf, &mut pos, ">;\n  .reg .b32 %r<")
    let _ = px_put_u64(out_buf, &mut pos, (max_vid + 1i32) as u64)
    let _ = px_put_str(out_buf, &mut pos, ">;\n  .reg .b64 %rd<")
    let _ = px_put_u64(out_buf, &mut pos, (max_vid + 1i32) as u64)
    let _ = px_put_str(out_buf, &mut pos, ">;\n  .reg .f32 %f<")
    let _ = px_put_u64(out_buf, &mut pos, (max_vid + 1i32) as u64)
    let _ = px_put_str(out_buf, &mut pos, ">;\n")
    let _ = px_put_str(out_buf, &mut pos, "  .reg .b32 %t_cta, %t_ntid, %t_tid, %t_gid, %t_len;\n")
    let _ = px_put_str(out_buf, &mut pos, "  .reg .b64 %t_addr, %t_off;\n")
    let _ = px_put_str(out_buf, &mut pos, "  .reg .pred %t_oob;\n\n")

    // Load parameters & compute 1D global thread index
    pi = 0usize
    while pi < n_params {
      let pty: i32 = var_ty[param_vids[pi] as usize]
      let load_ty: i32 = if px_is_slice(pty) { PT_U64 } else { pty }
      let _ = px_put_str(out_buf, &mut pos, "  ld.param.")
      let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(load_ty))
      let _ = px_put_byte(out_buf, &mut pos, 32u8)
      let _ = px_put_reg(out_buf, &mut pos, param_vids[pi], load_ty)
      let _ = px_put_str(out_buf, &mut pos, ", [_p")
      let _ = px_put_u64(out_buf, &mut pos, pi as u64)
      let _ = px_put_str(out_buf, &mut pos, "];\n")
      pi += 1usize
    }
    let _ = px_put_str(out_buf, &mut pos, "  ld.param.u32 %t_len, [_len];\n")
    let _ = px_put_str(out_buf, &mut pos, "  mov.u32 %t_cta, %ctaid.x;\n")
    let _ = px_put_str(out_buf, &mut pos, "  mov.u32 %t_ntid, %ntid.x;\n")
    let _ = px_put_str(out_buf, &mut pos, "  mov.u32 %t_tid, %tid.x;\n")
    let _ = px_put_str(out_buf, &mut pos, "  mad.lo.u32 %t_gid, %t_cta, %t_ntid, %t_tid;\n")
    let _ = px_put_str(out_buf, &mut pos, "  setp.ge.u32 %t_oob, %t_gid, %t_len;\n")
    let _ = px_put_str(out_buf, &mut pos, "  @%t_oob bra _exit;\n")
    if gid_vid >= 0i32 {
      let _ = px_put_str(out_buf, &mut pos, "  cvt.u64.u32 %rd")
      let _ = px_put_u64(out_buf, &mut pos, gid_vid as u64)
      let _ = px_put_str(out_buf, &mut pos, ", %t_gid;\n")
    }

    // Second pass: emit PTX instructions for non-header/non-latch blocks
    cur_bb = -1i32
    let mut skip_bb: bool = false
    let mut ei: usize = fn_idx + 1usize
    while ei < fn_end {
      let sk: i32 = step_kind[ei]
      let raw_ls: usize = step_a[ei] as usize
      let raw_lb: usize = raw_ls + (step_b[ei] as usize)
      let ls: usize = px_skip_ws(text_buf, raw_ls, raw_lb)
      let lb: usize = px_strip_meta(text_buf, ls, raw_lb)

      if sk == SK_BLOCK_HDR {
        cur_bb = px_parse_uint(text_buf, ls + 2usize, lb)
        skip_bb = (cur_bb == hdr_bb || cur_bb == latch_bb || cur_bb == exit_bb)
        if !skip_bb {
          let _ = px_put_str(out_buf, &mut pos, "bb")
          let _ = px_put_u64(out_buf, &mut pos, cur_bb as u64)
          let _ = px_put_str(out_buf, &mut pos, ":\n")
        }
        ei += 1usize
        continue
      }
      if skip_bb || cur_bb < 0i32 || sk == SK_CONST_UNIT || sk == SK_CLOSE_BRACE {
        ei += 1usize
        continue
      }

      if sk == SK_PHI {
        // Lowered via edge copies at predecessor block terminators
        ei += 1usize
        continue
      } else if sk == SK_GOTO {
        let mut pk: usize = 0usize
        while pk < n_phi_copies {
          if phi_pred[pk] == cur_bb {
            let pty: i32 = phi_ty[pk]
            let _ = px_put_str(out_buf, &mut pos, "  mov.")
            let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(pty))
            let _ = px_put_byte(out_buf, &mut pos, 32u8)
            let _ = px_put_reg(out_buf, &mut pos, phi_dest[pk], pty)
            let _ = px_put_str(out_buf, &mut pos, ", ")
            let _ = px_put_reg(out_buf, &mut pos, phi_val[pk], pty)
            let _ = px_put_str(out_buf, &mut pos, ";
")
          }
          pk += 1usize
        }
        let mut p: usize = px_skip_ws(text_buf, ls + 4usize, lb)
        let tgt: i32 = px_parse_uint(text_buf, p + 2usize, lb)
        if tgt == hdr_bb && body_bb >= 0i32 {
          let _ = px_put_str(out_buf, &mut pos, "  bra bb")
          let _ = px_put_u64(out_buf, &mut pos, body_bb as u64)
          let _ = px_put_str(out_buf, &mut pos, ";\n")
        } else if tgt == latch_bb || tgt == exit_bb {
          let _ = px_put_str(out_buf, &mut pos, "  bra _exit;\n")
        } else {
          let _ = px_put_str(out_buf, &mut pos, "  bra bb")
          let _ = px_put_u64(out_buf, &mut pos, tgt as u64)
          let _ = px_put_str(out_buf, &mut pos, ";\n")
        }
      } else if sk == SK_BRANCH {
        let mut p: usize = px_skip_ws(text_buf, ls + 6usize, lb)
        let cv: i32 = px_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = px_skip_ws(text_buf, p + 1usize, lb)
        let tbb: i32 = px_parse_uint(text_buf, p + 2usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = px_skip_ws(text_buf, p + 1usize, lb)
        let fbb: i32 = px_parse_uint(text_buf, p + 2usize, lb)
        let _ = px_put_str(out_buf, &mut pos, "  @%pp")
        let _ = px_put_u64(out_buf, &mut pos, cv as u64)
        let _ = px_put_str(out_buf, &mut pos, " bra ")
        if tbb == latch_bb || tbb == exit_bb {
          let _ = px_put_str(out_buf, &mut pos, "_exit;\n")
        } else {
          let _ = px_put_str(out_buf, &mut pos, "bb")
          let _ = px_put_u64(out_buf, &mut pos, tbb as u64)
          let _ = px_put_str(out_buf, &mut pos, ";\n")
        }
        let _ = px_put_str(out_buf, &mut pos, "  bra ")
        if fbb == latch_bb || fbb == exit_bb {
          let _ = px_put_str(out_buf, &mut pos, "_exit;\n")
        } else {
          let _ = px_put_str(out_buf, &mut pos, "bb")
          let _ = px_put_u64(out_buf, &mut pos, fbb as u64)
          let _ = px_put_str(out_buf, &mut pos, ";\n")
        }
      } else if sk == SK_RETURN {
        let _ = px_put_str(out_buf, &mut pos, "  bra _exit;\n")
      } else if sk == SK_INDEX_SET {
        // index_set %base, %idx, %val
        let mut p: usize = px_skip_ws(text_buf, ls + 9usize, lb)
        let bp: i32 = px_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = px_skip_ws(text_buf, p + 1usize, lb)
        let ix: i32 = px_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = px_skip_ws(text_buf, p + 1usize, lb)
        let vl: i32 = px_parse_uint(text_buf, p + 1usize, lb)
        let _ = px_put_str(out_buf, &mut pos, "  shl.b64 %t_off, %rd")
        let _ = px_put_u64(out_buf, &mut pos, ix as u64)
        let _ = px_put_str(out_buf, &mut pos, ", 2;\n  add.u64 %t_addr, %rd")
        let _ = px_put_u64(out_buf, &mut pos, bp as u64)
        let bty: i32 = if bp >= 0i32 && (bp as usize) < PX_MAX_VARS { var_ty[bp as usize] } else { PT_SLICE_MUT }
        let ety: i32 = px_slice_elem_ty(bty)
        let _ = px_put_str(out_buf, &mut pos, ", %t_off;\n  st.global.")
        let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(ety))
        let _ = px_put_str(out_buf, &mut pos, " [%t_addr], ")
        let _ = px_put_reg(out_buf, &mut pos, vl, ety)
        let _ = px_put_str(out_buf, &mut pos, ";\n")
      } else if sk == SK_STORE {
        // store %slot, %val -> register-promoted mov
        let mut p: usize = px_skip_ws(text_buf, ls + 5usize, lb)
        let dst_v: i32 = px_parse_uint(text_buf, p + 1usize, lb)
        while p < lb && text_buf[p] != 44u8 { p += 1usize }
        p = px_skip_ws(text_buf, p + 1usize, lb)
        let src_v: i32 = px_parse_uint(text_buf, p + 1usize, lb)
        if dst_v < 0i32 || (dst_v as usize) >= PX_MAX_VARS || src_v < 0i32 {
          return px_set_err(err_buf, "write_ptx: invalid store operands in #gpu kernel")
        }
        let sty: i32 = var_ty[dst_v as usize]
        if sty == PT_ERR {
          return px_set_err(err_buf, "write_ptx: untyped slot store in #gpu kernel")
        }
        let _ = px_put_str(out_buf, &mut pos, "  mov.")
        let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(sty))
        let _ = px_put_byte(out_buf, &mut pos, 32u8)
        let _ = px_put_reg(out_buf, &mut pos, dst_v, sty)
        let _ = px_put_str(out_buf, &mut pos, ", ")
        let _ = px_put_reg(out_buf, &mut pos, src_v, sty)
        let _ = px_put_str(out_buf, &mut pos, ";\n")
      } else {
        let dv: i32 = step_dest[ei]
        if dv < 0i32 || (dv as usize) >= PX_MAX_VARS {
          if sk == SK_FN_SIG || sk == SK_FN_ATTR || sk == SK_FN_OPEN || sk == SK_CLOSE_BRACE {
            ei += 1usize
            continue
          }
          return px_set_err(err_buf, "write_ptx: unsupported MIR instruction in #gpu kernel")
        }
        let dty: i32 = var_ty[dv as usize]
        let rhs: usize = px_find_after_eq(text_buf, ls, lb)

        if sk == SK_FIELD_GET {
          let _ = px_put_str(out_buf, &mut pos, "  cvt.u64.u32 %rd")
          let _ = px_put_u64(out_buf, &mut pos, dv as u64)
          let _ = px_put_str(out_buf, &mut pos, ", %t_len;\n")
        } else if sk == SK_CONST_FLOAT {
          let np: usize = px_skip_ws(text_buf, rhs + 11usize, lb)
          let mut ne: usize = np
          while ne < lb && !px_is_ws(text_buf[ne]) { ne += 1usize }
          let fv: f64 = px_parse_f64_dec(text_buf, np, ne)
          let bits: u32 = px_f32_to_bits(fv)
          let _ = px_put_str(out_buf, &mut pos, "  mov.f32 %f")
          let _ = px_put_u64(out_buf, &mut pos, dv as u64)
          let _ = px_put_str(out_buf, &mut pos, ", 0f")
          let _ = px_put_hex8(out_buf, &mut pos, bits)
          let _ = px_put_str(out_buf, &mut pos, ";\n")
        } else if sk == SK_CONST_INT || sk == SK_CONST_UINT {
          let skip_kw: usize = if sk == SK_CONST_INT { 9usize } else { 10usize }
          let np: usize = px_skip_ws(text_buf, rhs + skip_kw, lb)
          let mut ne: usize = np
          while ne < lb && !px_is_ws(text_buf[ne]) && text_buf[ne] != 91u8 { ne += 1usize }
          let _ = px_put_str(out_buf, &mut pos, "  mov.")
          let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(dty))
          let _ = px_put_byte(out_buf, &mut pos, 32u8)
          let _ = px_put_reg(out_buf, &mut pos, dv, dty)
          let _ = px_put_str(out_buf, &mut pos, ", ")
          let _ = px_put_range(out_buf, &mut pos, text_buf, np, ne)
          let _ = px_put_str(out_buf, &mut pos, ";\n")
        } else if sk == SK_CONST_BOOL {
          let np: usize = px_skip_ws(text_buf, rhs + 10usize, lb)
          let is_t: bool = np < lb && text_buf[np] == 116u8
          let _ = px_put_str(out_buf, &mut pos, "  setp.ne.u32 %pp")
          let _ = px_put_u64(out_buf, &mut pos, dv as u64)
          if is_t { let _ = px_put_str(out_buf, &mut pos, ", 1, 0;\n") }
          else { let _ = px_put_str(out_buf, &mut pos, ", 0, 0;\n") }
        } else if sk == SK_SLOT_ALLOC {
          // Promoted to scalar PTX register in Pass 1; zero .local memory traffic.
          ei += 1usize
          continue
        } else if sk == SK_COPY || sk == SK_LOAD {
          let mut p: usize = px_skip_ws(text_buf, rhs + 4usize, lb)
          let sv: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          let _ = px_put_str(out_buf, &mut pos, "  mov.")
          let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(dty))
          let _ = px_put_byte(out_buf, &mut pos, 32u8)
          let _ = px_put_reg(out_buf, &mut pos, dv, dty)
          let _ = px_put_str(out_buf, &mut pos, ", ")
          let _ = px_put_reg(out_buf, &mut pos, sv, dty)
          let _ = px_put_str(out_buf, &mut pos, ";\n")
        } else if sk == SK_INDEX_GET {
          let mut p: usize = px_skip_ws(text_buf, rhs + 9usize, lb)
          let bp: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = px_skip_ws(text_buf, p + 1usize, lb)
          let ix: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          let _ = px_put_str(out_buf, &mut pos, "  shl.b64 %t_off, %rd")
          let _ = px_put_u64(out_buf, &mut pos, ix as u64)
          let _ = px_put_str(out_buf, &mut pos, ", 2;\n  add.u64 %t_addr, %rd")
          let _ = px_put_u64(out_buf, &mut pos, bp as u64)
          let bty: i32 = if bp >= 0i32 && (bp as usize) < PX_MAX_VARS { var_ty[bp as usize] } else { PT_SLICE_IMM }
          let ety: i32 = px_slice_elem_ty(bty)
          let _ = px_put_str(out_buf, &mut pos, ", %t_off;\n  ld.global.")
          let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(ety))
          let _ = px_put_byte(out_buf, &mut pos, 32u8)
          let _ = px_put_reg(out_buf, &mut pos, dv, ety)
          let _ = px_put_str(out_buf, &mut pos, ", [%t_addr];\n")
        } else if sk == SK_BINOP {
          let op0: usize = px_skip_ws(text_buf, rhs + 5usize, lb)
          let mut op1: usize = op0
          while op1 < lb && !px_is_ws(text_buf[op1]) { op1 += 1usize }
          let mut p: usize = px_skip_ws(text_buf, op1, lb)
          let a_id: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = px_skip_ws(text_buf, p + 1usize, lb)
          let b_id: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          let aty: i32 = if a_id >= 0i32 && (a_id as usize) < PX_MAX_VARS { var_ty[a_id as usize] } else { dty }
          let suf: str = px_ptx_type_suffix(aty)

          if dty == PT_BOOL {
            let cmp: str = if px_eq_lit(text_buf, op0, op1, "eq") { "eq" }
              else if px_eq_lit(text_buf, op0, op1, "ne") { "ne" }
              else if px_eq_lit(text_buf, op0, op1, "lt") { "lt" }
              else if px_eq_lit(text_buf, op0, op1, "le") { "le" }
              else if px_eq_lit(text_buf, op0, op1, "gt") { "gt" }
              else if px_eq_lit(text_buf, op0, op1, "ge") { "ge" }
              else { "" }
            if cmp.len() == 0usize {
              return px_set_err(err_buf, "write_ptx: unsupported bool binop")
            }
            let _ = px_put_str(out_buf, &mut pos, "  setp.")
            let _ = px_put_str(out_buf, &mut pos, cmp)
            let _ = px_put_byte(out_buf, &mut pos, 46u8)
            let _ = px_put_str(out_buf, &mut pos, suf)
            let _ = px_put_byte(out_buf, &mut pos, 32u8)
            let _ = px_put_reg(out_buf, &mut pos, dv, PT_BOOL)
            let _ = px_put_str(out_buf, &mut pos, ", ")
            let _ = px_put_reg(out_buf, &mut pos, a_id, aty)
            let _ = px_put_str(out_buf, &mut pos, ", ")
            let _ = px_put_reg(out_buf, &mut pos, b_id, aty)
            let _ = px_put_str(out_buf, &mut pos, ";\n")
          } else {
            let is_bit_logic: bool = px_eq_lit(text_buf, op0, op1, "bitand") || px_eq_lit(text_buf, op0, op1, "bitor") || px_eq_lit(text_buf, op0, op1, "bitxor")
            let is_shift: bool = px_eq_lit(text_buf, op0, op1, "shl") || px_eq_lit(text_buf, op0, op1, "shr")
            let inst: str = if px_eq_lit(text_buf, op0, op1, "add") {
              if dty == PT_F32 { "add.rn.f32" } else { "add." }
            } else if px_eq_lit(text_buf, op0, op1, "sub") {
              if dty == PT_F32 { "sub.rn.f32" } else { "sub." }
            } else if px_eq_lit(text_buf, op0, op1, "mul") {
              if dty == PT_F32 { "mul.rn.f32" } else { "mul.lo." }
            } else if px_eq_lit(text_buf, op0, op1, "div") {
              if dty == PT_F32 { "div.rn.f32" } else { "div." }
            } else if px_eq_lit(text_buf, op0, op1, "rem") {
              "rem."
            } else if px_eq_lit(text_buf, op0, op1, "bitand") {
              "and."
            } else if px_eq_lit(text_buf, op0, op1, "bitor") {
              "or."
            } else if px_eq_lit(text_buf, op0, op1, "bitxor") {
              "xor."
            } else if px_eq_lit(text_buf, op0, op1, "shl") {
              "shl."
            } else if px_eq_lit(text_buf, op0, op1, "shr") {
              "shr."
            } else {
              ""
            }
            if inst.len() == 0usize {
              return px_set_err(err_buf, "write_ptx: unsupported arithmetic binop")
            }
            let bty: i32 = if b_id >= 0i32 && (b_id as usize) < PX_MAX_VARS { var_ty[b_id as usize] } else { PT_U32 }
            let sh_is_64: bool = is_shift && (bty == PT_U64 || bty == PT_I64)
            if sh_is_64 {
              let _ = px_put_str(out_buf, &mut pos, "  cvt.u32.u64 %t_cta, ")
              let _ = px_put_reg(out_buf, &mut pos, b_id, bty)
              let _ = px_put_str(out_buf, &mut pos, ";\n")
            }
            let _ = px_put_str(out_buf, &mut pos, "  ")
            let _ = px_put_str(out_buf, &mut pos, inst)
            if dty != PT_F32 {
              if is_bit_logic || px_eq_lit(text_buf, op0, op1, "shl") {
                if dty == PT_U64 || dty == PT_I64 {
                  let _ = px_put_str(out_buf, &mut pos, "b64")
                } else {
                  let _ = px_put_str(out_buf, &mut pos, "b32")
                }
              } else {
                let _ = px_put_str(out_buf, &mut pos, suf)
              }
            }
            if is_shift {
              let _ = px_put_byte(out_buf, &mut pos, 32u8)
              let _ = px_put_reg(out_buf, &mut pos, dv, dty)
              let _ = px_put_str(out_buf, &mut pos, ", ")
              let _ = px_put_reg(out_buf, &mut pos, a_id, aty)
              let _ = px_put_str(out_buf, &mut pos, ", ")
              if sh_is_64 {
                let _ = px_put_str(out_buf, &mut pos, "%t_cta")
              } else {
                let _ = px_put_reg(out_buf, &mut pos, b_id, PT_U32)
              }
              let _ = px_put_str(out_buf, &mut pos, ";
")
              ei += 1usize
              continue
            }
            let _ = px_put_byte(out_buf, &mut pos, 32u8)
            let _ = px_put_reg(out_buf, &mut pos, dv, dty)
            let _ = px_put_str(out_buf, &mut pos, ", ")
            let _ = px_put_reg(out_buf, &mut pos, a_id, aty)
            let _ = px_put_str(out_buf, &mut pos, ", ")
            let _ = px_put_reg(out_buf, &mut pos, b_id, aty)
            let _ = px_put_str(out_buf, &mut pos, ";\n")
          }
        } else if sk == SK_UNOP {
          let op0: usize = px_skip_ws(text_buf, rhs + 4usize, lb)
          let mut op1: usize = op0
          while op1 < lb && !px_is_ws(text_buf[op1]) { op1 += 1usize }
          let p: usize = px_skip_ws(text_buf, op1, lb)
          let a_id: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          if px_eq_lit(text_buf, op0, op1, "neg") {
            let _ = px_put_str(out_buf, &mut pos, "  neg.")
            let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(dty))
            let _ = px_put_byte(out_buf, &mut pos, 32u8)
            let _ = px_put_reg(out_buf, &mut pos, dv, dty)
            let _ = px_put_str(out_buf, &mut pos, ", ")
            let _ = px_put_reg(out_buf, &mut pos, a_id, dty)
            let _ = px_put_str(out_buf, &mut pos, ";\n")
          } else {
            return px_set_err(err_buf, "write_ptx: unsupported unop")
          }
        } else if sk == SK_SELECT {
          // select %cond, %t, %f
          let mut p: usize = px_skip_ws(text_buf, rhs + 6usize, lb)
          let c_id: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = px_skip_ws(text_buf, p + 1usize, lb)
          let t_id: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          while p < lb && text_buf[p] != 44u8 { p += 1usize }
          p = px_skip_ws(text_buf, p + 1usize, lb)
          let f_id: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          let _ = px_put_str(out_buf, &mut pos, "  selp.")
          let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(dty))
          let _ = px_put_byte(out_buf, &mut pos, 32u8)
          let _ = px_put_reg(out_buf, &mut pos, dv, dty)
          let _ = px_put_str(out_buf, &mut pos, ", ")
          let _ = px_put_reg(out_buf, &mut pos, t_id, dty)
          let _ = px_put_str(out_buf, &mut pos, ", ")
          let _ = px_put_reg(out_buf, &mut pos, f_id, dty)
          let _ = px_put_str(out_buf, &mut pos, ", %pp")
          let _ = px_put_u64(out_buf, &mut pos, c_id as u64)
          let _ = px_put_str(out_buf, &mut pos, ";\n")
        } else if sk == SK_CAST {
          // cast %src as <ty>
          let p: usize = px_skip_ws(text_buf, rhs + 4usize, lb)
          let s_id: i32 = px_parse_uint(text_buf, p + 1usize, lb)
          let sty: i32 = if s_id >= 0i32 && (s_id as usize) < PX_MAX_VARS { var_ty[s_id as usize] } else { PT_U64 }
          let _ = px_put_str(out_buf, &mut pos, "  cvt.")
          if dty == PT_F32 && sty != PT_F32 {
            let _ = px_put_str(out_buf, &mut pos, "rn.")
          } else if sty == PT_F32 && dty != PT_F32 {
            let _ = px_put_str(out_buf, &mut pos, "rzi.")
          }
          let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(dty))
          let _ = px_put_byte(out_buf, &mut pos, 46u8)
          let _ = px_put_str(out_buf, &mut pos, px_ptx_type_suffix(sty))
          let _ = px_put_byte(out_buf, &mut pos, 32u8)
          let _ = px_put_reg(out_buf, &mut pos, dv, dty)
          let _ = px_put_str(out_buf, &mut pos, ", ")
          let _ = px_put_reg(out_buf, &mut pos, s_id, sty)
          let _ = px_put_str(out_buf, &mut pos, ";\n")
        } else {
          return px_set_err(err_buf, "write_ptx: unsupported MIR instruction in #gpu kernel")
        }
      }
      ei += 1usize
    }

    let _ = px_put_str(out_buf, &mut pos, "_exit:\n  ret;\n}\n")
    if pos[1usize] != 0usize {
      return px_set_err(err_buf, "write_ptx: output buffer full")
    }
    pos[0usize] as i64
  }
}
