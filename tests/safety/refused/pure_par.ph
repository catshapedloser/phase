// refused: E_PURE_EFFECT
#pure
fn hit(o: &mut [i64]) -> i64 { o[0] = o[0] + 1i64
  o[0] }
fn main() -> i32 { region r { let a = alloc<i64>(1) in r
  par for i in 0..1000000 { hit(a) }
  print_i64(a[0]) }
  0i32 }
