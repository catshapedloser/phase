// std/core/tensor_rt.ph: Pure safe Phase replacement for runtime/phase_tensor_rt.c
// Group 1:
//   - mpo_ad_region_tape_bytes (replaces phase_mpo_ad_region_tape_bytes)
//   - mpo_linear_forward_ltr (replaces phase_mpo_linear_forward_ltr)
//
// Zero unsafe blocks. Zero C dependencies.

const USIZE_MAX: usize = 18446744073709551615usize;

pub fn mul_overflow_usize(a: usize, b: usize) -> bool {
  if a == 0usize || b == 0usize {
    return false
  }
  return a > USIZE_MAX / b
}

pub fn mpo_ad_region_tape_bytes(
  d_tot: usize,
  r1: usize,
  r2: usize,
  r3: usize,
  batch: usize
) -> usize {
  if r3 > USIZE_MAX - r2 {
    return 0usize
  }
  let r32 = r3 + r2
  if r32 > USIZE_MAX - r1 {
    return 0usize
  }
  let r_sum = r32 + r1
  if mul_overflow_usize(batch, d_tot) {
    return 0usize
  }
  let bd = batch * d_tot
  if mul_overflow_usize(bd, r_sum) {
    return 0usize
  }
  let elems = bd * r_sum
  if mul_overflow_usize(elems, 4usize) {
    return 0usize
  }
  return elems * 4usize
}

pub fn mpo_max_rank(ranks: &[usize]) -> usize {
  let mut m = 1usize
  let mut k = 0usize
  while k < 4usize {
    let ri = ranks[k]
    let ro = ranks[k + 1usize]
    if ri > m {
      m = ri
    }
    if ro > m {
      m = ro
    }
    k = k + 1usize
  }
  return m
}

pub fn mpo_linear_forward_ltr(
  d_tot: usize,
  dims: &[usize],
  ranks: &[usize],
  cores: &[f32],
  core_offs: &[usize],
  x: &[f32],
  y: &mut [f32],
  batch: usize,
  buf_a: &mut [f32],
  buf_b: &mut [f32]
) -> usize {
  if batch == 0usize || d_tot == 0usize {
    return 0usize
  }
  let mut cur_left = 1usize
  let mut cur_right = d_tot
  let mut k = 0usize
  while k < 4usize {
    let in_k = dims[k]
    let out_k = dims[k]
    let r_in = ranks[k]
    let r_out = ranks[k + 1usize]
    if in_k == 0usize {
      return 1usize
    }
    let next_right = cur_right / in_k
    let next_left = cur_left * out_k
    let out_len = batch * next_left * next_right * r_out
    let c_off = core_offs[k]

    let mut zi = 0usize
    while zi < out_len {
      if k == 3usize {
        y[zi] = 0.0f32
      } else if (k & 1usize) == 0usize {
        buf_a[zi] = 0.0f32
      } else {
        buf_b[zi] = 0.0f32
      }
      zi = zi + 1usize
    }

    let out_ro = out_k * r_out
    let mut b = 0usize
    while b < batch {
      let src_b = b * cur_left * cur_right * r_in
      let dst_b = b * next_left * next_right * r_out
      let mut l = 0usize
      while l < cur_left {
        let src_bl = src_b + l * cur_right * r_in
        let dst_bl = dst_b + l * out_k * next_right * r_out
        let mut ik = 0usize
        while ik < in_k {
          let mut rem = 0usize
          while rem < next_right {
            let src_base = src_bl + (ik * next_right + rem) * r_in
            let mut ri = 0usize
            while ri < r_in {
              let sval = if k == 0usize {
                x[src_base + ri]
              } else if (k & 1usize) == 1usize {
                buf_a[src_base + ri]
              } else {
                buf_b[src_base + ri]
              }
              let c_base = c_off + (ri * in_k + ik) * out_ro
              let mut ok = 0usize
              while ok < out_k {
                let dst_row = dst_bl + (ok * next_right + rem) * r_out
                let c_row = c_base + ok * r_out
                let mut ro = 0usize
                while ro < r_out {
                  let prod = sval * cores[c_row + ro]
                  if k == 3usize {
                    y[dst_row + ro] = y[dst_row + ro] + prod
                  } else if (k & 1usize) == 0usize {
                    buf_a[dst_row + ro] = buf_a[dst_row + ro] + prod
                  } else {
                    buf_b[dst_row + ro] = buf_b[dst_row + ro] + prod
                  }
                  ro = ro + 1usize
                }
                ok = ok + 1usize
              }
              ri = ri + 1usize
            }
            rem = rem + 1usize
          }
          ik = ik + 1usize
        }
        l = l + 1usize
      }
      b = b + 1usize
    }
    cur_left = next_left
    cur_right = next_right
    k = k + 1usize
  }
  return 0usize
}
