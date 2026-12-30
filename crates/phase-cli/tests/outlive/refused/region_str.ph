fn main() -> i32 {
  let mut s = "x"
  region r {
    let b = alloc<u8>(64) in r
    b[0] = 65
    s = bytes_to_str(b, 1)
  }
  region q {
    let b = alloc<u8>(64) in q
    b[0] = 66
  }
  println("[{s}]")
  0
}
