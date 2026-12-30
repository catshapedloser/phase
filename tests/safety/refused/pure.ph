// refused: E_PURE_EFFECT
#pure
fn f(o: &mut [i64]) -> i64 { o[0] = o[0] + 1i64
  o[0] }
fn g(o: &mut [i64]) -> i64 { let x = f(o)
  let y = f(o)
  x * 10i64 + y }
fn main() -> i32 { region r { let a = alloc<i64>(1) in r
  print_i64(g(a)) }
  0i32 }
