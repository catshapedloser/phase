// refused: E_PAR_ALIAS
fn rows(o: &mut [i64], w0: usize, h: usize) {
  par for y in 0..h { let w = w0 - y
    for x in 0usize..w { o[y * w + x] = y as i64 } }
}
fn main() -> i32 { region r { let a = alloc<i64>(8192) in r
  rows(a, 64usize, 32usize) }
  0i32 }
