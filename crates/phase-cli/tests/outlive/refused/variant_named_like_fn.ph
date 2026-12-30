enum Msg { Nope, pack(str) }
fn pack(s: str) -> i64 { s.len as i64 }
fn txt(b: &[u8]) -> str { bytes_to_str(b, 4) }
fn mk() -> Msg { let t = tensor<u8>[64](65); Msg::pack(txt(t.as_flat())) }
fn main() -> i32 { let m = mk(); let z = tensor<u8>[64](90); let q = pack("abc"); println("{q}"); match m { Msg::pack(s) => println("{s} {z[0]}"), Msg::Nope => {} }; 0 }
