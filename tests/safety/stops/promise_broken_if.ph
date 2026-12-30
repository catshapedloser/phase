// stops: integer mul overflow
struct H { d: &mut [i32] }
fn clear(p: &mut [i32]) -> () {
  p.fill(3i32)
  if p.len > 2usize { let mut q = p[0usize..2usize]
    q[0usize] = 2000000000i32 }
}
pub fn main() -> i32 {
  region r {
    let mut a = alloc<i32>(10usize) in r
    clear(a)
    print_i64((a[0usize] * 1000i32) as i64)
  }
  0i32
}
