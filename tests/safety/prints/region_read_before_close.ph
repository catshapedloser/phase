// prints: 17000
fn f(n: usize) -> i64 {
  let mut acc: i64 = 0i64
  let mut loc: [i32; 8] = [1i32; 8]
  region r2 {
    let mut g1: &mut [i32] = alloc<i32>(9usize) in r2
    for i in 0usize..9usize { g1[i] = 1i32 }
    region r3 {
      for i in 0usize..g1.len { acc = acc + ((g1[i] * 1000i32) as i64) }
    }
  }
  for i in 0usize..8usize { acc = acc + ((loc[i] * 1000i32) as i64) }
  acc
}
pub fn main() -> i32 {
  print_i64(f(3usize))
  0i32
}
