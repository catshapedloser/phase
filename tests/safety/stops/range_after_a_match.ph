// stops: index out of bounds
#noinline
fn f(k: u64, s: &[u64]) -> u64 {
    let mut z: u64 = 0
    match k {
        0 => { z = 1 }
        1 => { z = 2 }
        2 => { assert(s.len >= 8) }
        3 => { z = 4 }
        _ => { if s.len < 8 { z = 5 } else { z = 6 } }
    }
    return z + s[k & 7]
}
fn main() { let t: [u64; 2] = [1; 2]
 println("{}", f(7, &t)) }
