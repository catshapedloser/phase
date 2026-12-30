// refused: E_BORROW_ALIAS
struct Two { a: &mut [i64], b: &mut [i64] }
fn split(s: &mut [i64], k: usize) -> Two { Two(&mut s[0usize..8usize], &mut s[k..(k+8usize)]) }
fn go(p: &mut [i64], q: &mut [i64]) -> i64 { let mut s = 0i64
  for i in 0usize..8usize { p[0] = 1i64
    q[0] = 5i64
    s = s + p[0] }
  s }
fn main() -> i32 { region r { let a = alloc<i64>(32) in r
  let t = split(a, 4usize)
  print_i64(go(t.a, t.b)) }
  0i32 }
