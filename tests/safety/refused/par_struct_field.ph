// refused: E_PAR_ALIAS
struct C { pub n: i64 }
fn bump(c: &mut C) { c.n = c.n + 1i64 }
fn main() -> i32 { let mut c = C(0i64)
  par for i in 0..100000 { bump(&mut c) }
  print_i64(c.n)
  0i32 }
