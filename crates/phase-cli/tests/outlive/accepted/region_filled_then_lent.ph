// prints: 7 65
struct S { t: tensor<u8>[4], n: i64 }
fn show(s: &S) { println("{s.n} {s.t[0]}") }
fn main() -> i32 {
  region r {
    let a = alloc<S>(1) in r
    a[0] = S(tensor<u8>[4](65), 7)
    show(&a[0])
  }
  0
}
