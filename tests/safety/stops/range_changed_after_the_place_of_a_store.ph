// stops: store_32 byte offset out of bounds
#noinline
fn f(k: usize, s: &mut [u8]) {
    let mut i: usize = k
    if s.len < 8 { return }
    store_le32(s, i, { i = 0; 5u32 })
}
fn main() { let mut t: [u8; 16] = [1; 16]
 f(4000, &mut t)
 println("{}", t[0]) }
