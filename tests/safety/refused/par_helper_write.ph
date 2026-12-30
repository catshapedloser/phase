// refused: E_PAR_ALIAS
fn put(o: &mut [i64], v: i64) { o[0] = o[0] + v }
fn f(o: &mut [i64]) { par for i in 0..o.len { put(o, 1i64) } }
fn main() -> i32 { region r { let a = alloc<i64>(100000) in r
  f(a) 
  print_i64(a[0]) }
  0i32 }
