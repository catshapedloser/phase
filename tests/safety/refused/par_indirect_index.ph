// refused: E_PAR_ALIAS
fn f(o: &mut [i64], ix: &[usize]) requires o.len == ix.len { par for i in 0..o.len { o[ix[i]] = i as i64 } }
fn main() -> i32 { region r { let a = alloc<i64>(4096) in r
  let b = alloc<usize>(4096) in r
  f(a, b) 
  print_i64(a[0]) }
  0i32 }
