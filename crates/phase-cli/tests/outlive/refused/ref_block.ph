fn main() -> i32 {
  let z = 1
  let mut r = &z
  if true {
    let x = 41
    r = &x
  }
  println("{*r}")
  0
}
