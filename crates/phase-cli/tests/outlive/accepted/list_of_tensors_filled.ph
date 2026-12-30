// prints: 2
fn main() -> i32 {
  region r {
    let a = alloc<tensor<u8>[4]>(2) in r
    a[0] = tensor<u8>[4](65)
    println("{a.len}")
  }
  0
}
