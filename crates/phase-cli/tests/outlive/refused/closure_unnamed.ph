fn main() -> i32 { let f = |v: u8| tensor<u8>[64](v).as_flat(); let s = f(65); let z = tensor<u8>[64](90); println("{s[1]}{z[1]}"); 0 }
