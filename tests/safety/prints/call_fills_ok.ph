// prints: 5000
fn five(s: &mut [i32]) -> () { s.fill(5i32) }
pub fn main() -> i32 {
  region r {
    let mut a = alloc<i32>(8usize) in r
    five(a)
    print_i64((a[5usize] * 1000i32) as i64)
  }
  0i32
}
