enum Maybe { None, Some(str) }
fn make() -> Maybe {
  let b = tensor<u8>[64](65)
  Maybe::Some(bytes_to_str(b.as_flat(), 64))
}
fn main() -> i32 {
  match make() {
    Maybe::Some(s) => println("[{s}]"),
    Maybe::None => println("none")
  }
  0
}
