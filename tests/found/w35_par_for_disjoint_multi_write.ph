// Minimal repro for E_PAR_ALIAS blocking disjoint multi-byte pixel copies
// and row-disjoint helper calls inside `par for`.
// Every row `y` writes strictly to [off + y*row_b, off + (y+1)*row_b), so
// iterations are provably disjoint.

fn copy_rgb_row(src: &[u8], dst: &mut [u8], sbase: usize, dbase: usize, w: usize) -> i32 {
  for x in 0usize..w {
    let sx: usize = sbase + (w - 1usize - x) * 3usize
    let dx: usize = dbase + x * 3usize
    dst[dx] = src[sx]
    dst[dx + 1usize] = src[sx + 1usize]
    dst[dx + 2usize] = src[sx + 2usize]
  }
  0i32
}

fn flip_h_multi_write(src: &[u8], dst: &mut [u8], off: usize, w: usize, h: usize) -> i32 {
  let row_b: usize = w * 3usize
  par for y in 0usize..h {
    for x in 0usize..w {
      for c in 0usize..3usize {
        dst[y * row_b + x * 3usize + c + off] = src[y * row_b + (w - 1usize - x) * 3usize + c + off]
      }
    }
  }
  0i32
}

fn flip_h_helper(src: &[u8], dst: &mut [u8], off: usize, w: usize, h: usize) -> i32 {
  let row_b: usize = w * 3usize
  par for y in 0usize..h {
    let base: usize = off + y * row_b
    let _r = copy_rgb_row(src, dst, base, base, w)
  }
  0i32
}

fn main() -> i32 { 0i32 }
