// stops: aliasing mutable borrows: arguments overlap
struct Im { a: &mut [i64] }
fn go(m: Im, q: &mut [i64]) -> i64 { m.a[0] = 1i64
  q[0] = 5i64
  m.a[0] }
fn run(a: &mut [i64], k: usize) -> i64 { go(Im(&mut a[0usize..8usize]), &mut a[k..(k+8usize)]) }
fn main() -> i32 { region r { let a = alloc<i64>(16) in r
  print_i64(run(a, 0usize)) }
  0i32 }
