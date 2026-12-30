// refused: E_PAR_ALIAS
fn f(o: &mut [i64]) { par for i in 0..o.len { o[i % 4usize] = i as i64 } }
fn main() -> i32 { region r { let a = alloc<i64>(4096) in r
  f(a) 
  print_i64(a[0]) }
  0i32 }
