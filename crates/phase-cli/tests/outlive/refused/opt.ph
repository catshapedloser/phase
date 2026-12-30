enum Opt { None, Some(tensor<u8>[64]) }
fn mk() -> Opt { Opt::Some(tensor<u8>[64](65)) }
fn main() -> i32 {
  let z = tensor<u8>[64](1)
  let mut s = z.as_flat()
  if true { let o = mk(); match o { Opt::Some(t) => { s = t.as_flat() }, Opt::None => {} } }
  println("{s[1]}")
  0
}
