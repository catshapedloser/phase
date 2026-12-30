// refused: E_UNSAFE_REQUIRED
fn main() -> i32 { let p = 4096usize as *mut i64
  let s = p.as_slice(10usize)
  print_i64(s[0usize])
  0i32 }
