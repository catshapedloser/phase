// stops: integer mul overflow
struct H { d: &mut [i32], n: i32 }
fn poke(h: H) -> bool { let mut k = h
  k.d[0usize] = 2000000000i32
  true }
pub fn main() -> i32 {
  let mut a: [i32; 2] = [1i32; 2]
  for i in 0usize..2usize { a[i] = 3i32 }
  let mut n = 0i32
  while poke(H(&mut a[0usize..2usize], 1i32)) && n < 1i32 { n = n + 1i32
    for i in 0usize..2usize { print_i64((a[i] * 1000i32) as i64) } }
  for i in 0usize..2usize { print_i64((a[i] * 1000i32) as i64) }
  0i32
}
