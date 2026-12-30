// refused: E_PAR_ALIAS
fn main() -> i32 { region r { let a = alloc<i64>(64) in r
  par for i in 0..1000 { for j in 0usize..64usize { a[j] = a[j] + 1i64 } }
  print_i64(a[0]) }
  0i32 }
