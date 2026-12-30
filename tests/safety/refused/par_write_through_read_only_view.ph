// refused: E_IMMUT_ASSIGN
fn sneaky(a: &[i64]) -> () {
  let mut p = a[0usize..1usize]
  p[0usize] = p[0usize] + 1i64
}
pub fn main() -> i32 {
  region r {
    let a: &mut [i64] = alloc<i64>(64usize) in r
    par for w in 0usize..200000usize { sneaky(a) }
    print_i64(a[0usize])
  }
  0i32
}
