// prints: 10
struct S { k: i32, d: [i32; 4] }
fn go(a: &[i32]) -> i64 {
  let mut s: S = S(1i32, [1i32; 4])
  par for i in 0usize..4usize { s.d[i] = a[i] }
  (s.d[0usize] + s.d[3usize]) as i64
}
pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(4usize) in r
    for i in 0usize..4usize { a[i] = 5i32 }
    print_i64(go(a))
  }
  0i32
}
