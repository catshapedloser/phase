// refused: E_PAR_ALIAS
fn rows(o: &mut [i64], w: usize, h: usize) requires o.len == w * h {
  par for y in 1..h { for x in 0usize..w { o[y * w + x] = o[(y - 1usize) * w + x] + 1i64 } }
}
fn main() -> i32 { region r { let a = alloc<i64>(4096) in r
  rows(a, 64usize, 64usize)
  print_i64(a[4095]) }
  0i32 }
