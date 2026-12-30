fn pick() -> &i64 {
  let x = 41
  &x
}
fn main() -> i32 {
  let r = pick()
  println("{*r}")
  0
}
