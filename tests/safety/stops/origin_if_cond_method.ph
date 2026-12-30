// stops: integer mul overflow
struct H { d: &mut [i32], n: i32 }
impl H { fn poke(&mut self) -> bool { self.d[1usize] = 2000000000i32
  true } }
pub fn main() -> i32 {
  let mut a: [i32; 8] = [1i32; 8]
  for i in 0usize..8usize { a[i] = 3i32 }
  if H(&mut a[0usize..8usize], 1i32).poke() { print_i64(0i64) }
  let mut t: i64 = 0i64
  for i in 0usize..8usize { t = t + ((a[i] * 1000i32) as i64) }
  print_i64(t)
  0i32
}
