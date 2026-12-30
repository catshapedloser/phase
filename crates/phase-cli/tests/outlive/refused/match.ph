fn mkt(v: u8) -> tensor<u8>[64] { tensor<u8>[64](v) }
enum Opt { None, Some(tensor<u8>[64]) }
fn main() -> i32 { let b = mkt(65); let s = b.as_flat(); let o = Opt::Some(b); match o { Opt::Some(t) => println("{t[0]}"), Opt::None => {} }; println("{s[1]}"); 0 }
