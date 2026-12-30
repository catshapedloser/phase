// refused: E_NO_ZERO_VALUE
fn mk<T>(x: T) -> i64 { region r { let a = alloc<T>(4) in r
  a[0] = x }
  0i64 }
pub fn main() -> i32 { let n = 4i64
  print_i64(mk(&n))
  0i32 }
