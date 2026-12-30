// stops: integer mul overflow
struct H { d: &mut [i32], e: &mut [i32] }
fn zero(s: &mut [i32]) -> () { s.fill(0i32) }
pub fn main() -> i32 {
  region r {
    let a = alloc<i32>(8usize) in r
    let b = alloc<i32>(8usize) in r
    let mut h = H(a, b)
    h.e[5usize] = 2000000000i32
    zero(h.d)
    print_i64((h.e[5usize] * 1000i32) as i64)
  }
  0i32
}
