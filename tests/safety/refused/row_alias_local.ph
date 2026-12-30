// refused: E_USE_AFTER_MOVE
fn rows(o: &mut [i64], w: usize, h: usize) requires o.len == w * h {
  let t = o
  par for y in 0..h { for x in 0usize..w { o[y * w + x] = t[(h - 1usize - y) * w + x] + 1i64 } }
}
fn main() -> i32 { region r { let a = alloc<i64>(4096) in r
  rows(a, 64usize, 64usize) }
  0i32 }
