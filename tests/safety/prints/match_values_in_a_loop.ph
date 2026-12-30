// prints: 1111 50 1126 0 1 2 3
const A: i64 = 3i64
const B: u8 = 7u8
fn f(o: Option<i64>, n: i64) -> i64 {
  let mut t = 0i64
  for i in 0..n {
    match o { None => { t += 1i64 }, Some(A) => { t += 10i64; continue }, Some(k) => { if k > 5i64 { return t }; t += k } }
    match i { A => { t += 100i64 }, 1 => { t += 1000i64 }, other => { t += other } }
  }
  t
}
fn g(b: u8) -> i64 { match b { B => { return 1i64 }, 9 => { return 2i64 }, _ => { return 3i64 } } }
fn main() { print_i64(f(None, 5i64)); print_i64(f(Some(3i64), 5i64)); print_i64(f(Some(4i64), 5i64)); print_i64(f(Some(6i64), 5i64))
  print_i64(g(7u8)); print_i64(g(9u8)); print_i64(g(8u8)) }
