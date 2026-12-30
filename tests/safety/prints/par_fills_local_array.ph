// prints: 4
fn go(a: &[i32]) -> i64 {
  let mut loc: [i32; 8] = [1i32; 8]
  par for i in 0usize..4usize { loc[i] = a[3usize - i] }
  let mut t: i64 = 0i64
  for i in 0usize..8usize { t = t + (loc[i] as i64) }
  t
}
pub fn main() -> i32 {
  region r {
    let a: &mut [i32] = alloc<i32>(4usize) in r
    for i in 0usize..4usize { a[i] = 0i32 }
    print_i64(go(a))
  }
  0i32
}
