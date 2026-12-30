// Minimal reproducer for E_PAR_ALIAS blocking parallel in-place strided butterflies
// (e.g. top 4 qubits of 26q/29q/30q inplace quantum simulation and FFT stages).
// Each iteration c accesses strictly disjoint slices of `re` and `im`:
//   [lo..hi] and [stride + lo .. stride + hi] where 0 <= lo < hi <= stride.
// Phase currently rejects this with [E_PAR_ALIAS] duplicate mutable alias /
// not provably injective in `c`, forcing the final 4 qubits (n_blk < 15) to run
// single-threaded in `apps/phase_quantum_sim/phase_quantum_sim.ph` (2.35x slower
// than C++20 -ffast-math on 26q x 1L inplace: 193.64 ms vs 82.23 ms).

fn pair_step(r0: &mut [f32], i0: &mut [f32], r1: &mut [f32], i1: &mut [f32], c: f32, s: f32) -> () {
  let n: usize = r0.len()
  for k in 0usize..n {
    let ar: f32 = r0[k]; let br: f32 = r1[k]
    let ai: f32 = i0[k]; let bi: f32 = i1[k]
    r0[k] = c * ar - s * br
    r1[k] = s * ar + c * br
    i0[k] = c * ai - s * bi
    i1[k] = s * ai + c * bi
  }
}

fn main() -> i32 {
  let stride: usize = 65536usize
  let n: usize = stride * 2usize
  region r {
    let re: &mut [f32] = alloc<f32>(n) in r
    let im: &mut [f32] = alloc<f32>(n) in r
    par for i in 0usize..n { re[i] = 0.0f32 }
    par for i in 0usize..n { im[i] = 0.0f32 }
    re[0] = 1.0f32
    let n_chunks: usize = 60usize
    let chunk_sz: usize = (stride + n_chunks - 1usize) / n_chunks
    #tile(1)
    par for c in 0usize..n_chunks {
      let lo: usize = c * chunk_sz
      let hi: usize = if lo + chunk_sz > stride { stride } else { lo + chunk_sz }
      if lo < hi {
        pair_step(
          &mut re[lo..hi], &mut im[lo..hi],
          &mut re[stride + lo .. stride + hi], &mut im[stride + lo .. stride + hi],
          0.70710677f32, 0.70710677f32
        )
      }
    }
  }
  return 0i32
}
