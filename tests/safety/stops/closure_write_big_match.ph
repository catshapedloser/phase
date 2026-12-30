// stops: integer mul overflow
fn poke(p: &mut [i32], z: i32) -> () { p[1usize] = z }
pub fn main() -> i32 {
  let mut acc: i64 = 0i64
  let mut loc: [i32; 8] = [1i32; 8]
  let mut p = loc[2usize..7usize]
  for i in 0usize..p.len { p[i] = (i % 5usize) as i32 }
  match p.len { 5usize => { let c = |z| { p[1usize] = z }
    c(2000000000i32) }
    _ => {} }
  acc = acc + ((p[1usize] * 1000i32) as i64)
  print_i64(acc)
  0i32
}
