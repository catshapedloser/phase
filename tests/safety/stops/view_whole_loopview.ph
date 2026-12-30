// stops: integer mul overflow
fn clear(p: &mut [i32]) -> () {
  p.fill(3i32)
  for k in 0usize..2usize { let mut q = p[0usize..2usize]
    q[k] = 2000000000i32 }
}
pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(10usize) in r
    clear(a)
    let mut t: i64 = 0i64
    for i in 0usize..10usize { t = t + ((a[i] * 1000i32) as i64) }
    print_i64(t)
  }
  0i32
}
