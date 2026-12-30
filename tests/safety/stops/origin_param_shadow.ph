// stops: integer mul overflow
fn two(p: &mut [i32], q: &mut [i32]) -> () { let p = q
  p.fill(3i32) }
pub fn main() -> i32 {
  region r { let a: &mut [i32] = alloc<i32>(8usize) in r
  let b: &mut [i32] = alloc<i32>(8usize) in r
  a[1usize] = 2000000000i32
  two(a, b)
  let mut t: i64 = 0i64
  for i in 0usize..8usize { t = t + ((a[i] * 1000i32) as i64) }
  print_i64(t) }
  0i32
}
