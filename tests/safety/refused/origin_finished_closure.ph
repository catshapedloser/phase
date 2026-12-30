// refused: E_BORROW_ALIAS
pub fn main() -> i32 {
  let mut a: [i64; 8] = [1i64; 8]
  let s = { let mut p = a[0usize..4usize]
    let f = |z| { p[0usize] = z }
    if true { f(5i64)
      let x = a[0usize]
      f(6i64)
      x } else { 0i64 } }
  print_i64(s)
  0i32
}
