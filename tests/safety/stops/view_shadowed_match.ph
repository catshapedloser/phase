// stops: integer mul overflow
fn two(p: &mut [i32], q: &mut [i32]) -> () { match (q, 1i32) { (p, _) => p.fill(3i32) } }
pub fn main() -> i32 {
  region r { let a: &mut [i32] = alloc<i32>(2usize) in r
  let b: &mut [i32] = alloc<i32>(2usize) in r
  a[0usize] = 2000000000i32
  two(a, b)
  for i in 0usize..2usize { print_i64((a[i] * 1000i32) as i64) } }
  0i32
}
