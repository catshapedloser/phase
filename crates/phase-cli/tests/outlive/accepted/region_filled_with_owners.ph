// prints: 7
struct S { t: tensor<u8>[4], n: i64 }
fn main() -> i32 {
  region r {
    let a = alloc<S>(1) in r
    a[0] = S(tensor<u8>[4](65), 7)
    for q in a { println("{q.n}") }
  }
  0
}
