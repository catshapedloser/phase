// prints: 65
struct Doc { data: tensor<u8>[4], body: &[u8] }
fn read() -> Doc { let d = tensor<u8>[4](65); let b = d.as_flat(); Doc(d, b) }
fn same(a: Doc) -> Doc { a }
fn main() -> i32 { let d = same(read()); println("{d.body[0]}"); 0 }
