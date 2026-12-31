// stops: index out of bounds
#noinline
fn f(o: Option<u64>, t: &[u64; 16]) -> u64 {
    let x: u64 = 3
    if let Some(x) = o { return t[x] }
    return t[x]
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(Some(200), &t)) }
