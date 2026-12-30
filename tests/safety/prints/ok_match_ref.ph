// prints: 2
struct P { a: i64, b: i64 } fn pick(p: &P, k: i64) -> &i64 { match k { 0 => &p.a, _ => &p.b } }
pub fn main() -> i32 {
  let p = P { a: 1, b: 2 }; print_i64(*pick(&p, 1))
  0i32
}
