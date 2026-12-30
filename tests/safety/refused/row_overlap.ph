// refused: E_PAR_ALIAS
fn rows(o: &mut [i64], w: usize, h: usize) requires o.len >= w * h + w {
  par for y in 0..h { for x in 0usize..(w + 1usize) { o[y * w + x] = y as i64 } }
}
fn main() -> i32 { region r { let a = alloc<i64>(8192) in r
  rows(a, 64usize, 64usize) }
  0i32 }
