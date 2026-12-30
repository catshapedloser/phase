// stops: integer mul overflow
fn zero(s: &mut [i32]) -> () { s.fill(0i32) }
pub fn main() -> i32 {
  region r {
    let mut a = alloc<i32>(8usize) in r
    a[5usize] = 2000000000i32
    zero(a[0usize..2usize])
    print_i64((a[5usize] * 1000i32) as i64)
  }
  0i32
}
