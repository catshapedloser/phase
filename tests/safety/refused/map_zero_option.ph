// refused: E_NO_ZERO_VALUE
pub fn main() -> i32 { region r { let a = alloc<Option<&i64>>(4) in r
  match a[1] { Some(p) => print_i64(*p), None => print_i64(0i64) } }
  0i32 }
