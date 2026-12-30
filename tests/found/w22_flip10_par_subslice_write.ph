// language-gaps/w22_flip10_par_subslice_write.ph
// Minimal reproducer: inside `par for f in 0usize..n`, writing to disjoint
// strided output slots `out[f * stride + k]` passes E_PAR_ALIAS only when the
// inner loop upper bound is syntactically `stride` (requiring an early `break`
// when `actual_len < stride`), and forces an intermediate per-thread `tmp`
// buffer copy rather than passing a disjoint slice directly to a helper.
// Observed in apps/phase_zstd/phase_zstd.ph (zstd_decompress_frames_par).

fn fill_tmp(tmp: &mut [u8], n: usize, v: u8) {
  if n <= tmp.len {
    for i in 0usize..n { tmp[i] = v }
  }
}

#tile(64)
fn par_strided_copy(out: &mut [u8], n: usize, stride: usize, actual_len: usize)
  requires out.len >= n * stride
{
  par for f in 0usize..n {
    region lr {
      let mut tmp = alloc<u8>(stride) in lr
      fill_tmp(tmp, actual_len, (f & 255usize) as u8)
      let base: usize = f * stride
      if base + stride <= out.len && stride <= tmp.len {
        for k in 0usize..stride {
          if k >= actual_len { break }
          out[base + k] = tmp[k]
        }
      }
    }
  }
}

fn main() -> i32 {
  region r {
    let mut out = alloc<u8>(64usize * 16usize) in r
    par_strided_copy(out, 64usize, 16usize, 12usize)
    if out[0usize] == 0u8 && out[16usize] == 1u8 { 0i32 } else { 1i32 }
  }
}
