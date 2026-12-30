// prints: 0
pub fn main() -> i32 { region r { let a = alloc<&[i64]>(4) in r
  print_i64(a[1].len as i64) }
  0i32 }
