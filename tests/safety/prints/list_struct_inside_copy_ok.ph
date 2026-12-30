// prints: 35 1 40
struct P { x: i64, y: i64 }
struct W { n: i64, l: [P; 2] }
struct Two { a: W, b: i64 }
pub fn main() -> i32 { let mut a = W(5i64, [P(1i64, 2i64), P(3i64, 4i64)])
  let b = a
  a.l[1usize].x = 9i64
  a.n = 6i64
  print_i64(b.l[1usize].x * 10i64 + b.n)
  let mut t = [Two(b, 1i64), Two(a, 2i64)]
  let kept = t
  t[0usize].a.l[0usize].x = 40i64
  print_i64(kept[0usize].a.l[0usize].x)
  print_i64(t[0usize].a.l[0usize].x)
  0i32
}
