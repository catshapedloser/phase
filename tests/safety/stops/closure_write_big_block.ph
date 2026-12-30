// stops: integer mul overflow
pub fn main() -> i32 {
  let mut acc: i64 = 0i64
  let mut loc: [i32; 8] = [1i32; 8]
  let mut p = loc[2usize..7usize]
  for i in 0usize..p.len { p[i] = (i % 5usize) as i32 }
  let c = |z| { let k = 1usize
    p[k] = z }
  c(2000000000i32)
  for i in 0usize..p.len { acc = acc + ((p[i] * 1000i32) as i64) }
  print_i64(acc)
  0i32
}
