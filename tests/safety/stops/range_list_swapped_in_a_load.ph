// stops: load_32 byte offset out of bounds
#noinline
fn f(a: &[u8], b: &[u8]) -> u32 {
    let mut s = a
    return load_le32(s, 150 + ({ s = b; assert(s.len >= 200); 0 } & 7))
}
fn main() { let t: [u8; 16] = [1; 16]
 let u: [u8; 300] = [2; 300]
 println("{}", f(&t, &u)) }
