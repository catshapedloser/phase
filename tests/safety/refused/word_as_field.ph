// refused: E_PARSE_IDENT
struct S { copy: i64 }
pub fn main() -> i32 { let s = S { copy: 3i64 }
  print_i64(s.copy)
  0i32 }
