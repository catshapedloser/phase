fn mk() in r -> &mut [u8] { let p = alloc<u8>(8) in r; for i in 0..8 { p[i] = 65 }; p }
fn fill() in q { let w = alloc<u8>(8) in q; for i in 0..8 { w[i] = 90 }; println("{w[0]}") }
fn main() -> i32 { let z = tensor<u8>[2](1); let mut s = z.as_flat(); region r { s = mk() }; region q { fill() }; println("{s[cli_arg_count() as usize]}"); 0 }
