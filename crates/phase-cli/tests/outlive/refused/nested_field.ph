struct A { name: str }
struct B { a: A, n: i64 }
fn main() -> i32 {
  let mut o = B(A("x"), 1)
  if true { let b = tensor<u8>[64](65); o.a.name = bytes_to_str(b.as_flat(), 64) }
  println("[{o.a.name}]")
  0
}
