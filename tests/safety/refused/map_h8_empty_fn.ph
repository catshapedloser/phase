// refused: E_NO_ZERO_VALUE
pub fn main() -> i32 { region r { let a = alloc<fn(i64) -> i64>(4) in r
  let f = a[2]
  print_i64(f(1i64)) }
  0i32 }
