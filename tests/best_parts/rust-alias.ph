// Rust | writing while someone else holds it is refused
// refused: E_
fn two(a: &mut [i64], b: &mut [i64]) { a[0] = 1; b[0] = 2 }
fn main() -> i32 {
  region r {
    let mut out = alloc<i64>(4) in r
    two(&mut out, &mut out)
  }
  0
}
