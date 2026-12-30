// refused: E_IMMUT_ASSIGN
fn bump(a: &[i64]) -> () {
  let mut p = a[0usize..2usize]
  p[0usize] = 99i64
}
pub fn main() -> i32 {
  region r {
    let a: &mut [i64] = alloc<i64>(4usize) in r
    bump(a)
    print_i64(a[0usize])
  }
  0i32
}
