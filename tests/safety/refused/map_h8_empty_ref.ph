// refused: E_NO_ZERO_VALUE
pub fn main() -> i32 { region r { let a = alloc<&i64>(4) in r
  print_i64(*a[2]) }
  0i32 }
