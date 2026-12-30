// refused: E_PAR_ALIAS
fn go(o: &mut [i64], n: usize) { par for i in 0..n { let k = (i as u8) as usize
   o[k] = i as i64 } }
fn main() -> i32 { region r { let a = alloc<i64>(256) in r
  go(a, 100000usize) }
  0i32 }
