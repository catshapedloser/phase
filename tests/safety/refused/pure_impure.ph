// refused: E_PURE_EFFECT
#pure
fn f(o: &mut [i64]) -> i64 { o[0] = o[0] + 1i64
  o[0] }
fn main() -> i32 { region r { let a = alloc<i64>(1) in r
  print_i64(f(a) + f(a)) }
  0i32 }
