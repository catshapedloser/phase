// prints: 9
struct S { l: &mut [i64], r: &mut [i64] }
fn go(v: Option<S>) -> i64 { match v { Some(s) => { let mut w = s
  w.r[0usize] = 9i64
  w.r[0usize] }, None => 0i64 } }
fn run(a: &mut [i64], k: usize) -> i64 { go(Some(S(&mut a[k..(k + 2usize)], &mut a[(k + 2usize)..(k + 4usize)]))) }
pub fn main() -> i32 {
  region r { let a: &mut [i64] = alloc<i64>(8usize) in r
  print_i64(run(a, 0usize)) }
  0i32
}
