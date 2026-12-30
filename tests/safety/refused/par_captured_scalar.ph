// refused: E_PAR_ALIAS
fn main() -> i32 {
  let mut c: i64 = 0i64
  par for i in 0..100000 { c = c + 1i64 }
  print_i64(c)
  0i32
}
