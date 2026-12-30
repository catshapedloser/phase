// prints: true false true false true false true
// fixed: 51b7ac2 == compares values, whatever they are made of
struct P { x: i64, name: str }
enum E { None0, Num(i64), Pair(i64, i64) }
fn same(a: &i64, b: &i64) -> bool { a == b }
fn main() -> i32 {
  let a: P = P { x: 1i64, name: "cat" }
  let b: P = P { x: 1i64, name: "cat" }
  let c: P = P { x: 1i64, name: "car" }
  println(a == b)
  println(a == c)
  println(E::Num(3i64) == E::Num(3i64))
  println(E::Pair(1i64, 2i64) == E::Pair(1i64, 3i64))
  let m: i64 = 5i64
  let n: i64 = 5i64
  println(same(&m, &n))
  println("abcdefghi" == "abcdefghj")
  println("abcdefghi" == "abcdefghi")
  return 0
}
