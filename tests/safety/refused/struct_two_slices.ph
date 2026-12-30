// refused: E_USE_AFTER_MOVE
struct Im { a: &mut [i64], b: &mut [i64] }
fn go(m: Im, n: usize) { par for i in 0..n { m.a[i] = m.b[n - 1usize - i] + 1i64 } }
fn main() -> i32 { region r { let a = alloc<i64>(4096) in r
  go(Im(a, a), 4096usize) }
  0i32 }
