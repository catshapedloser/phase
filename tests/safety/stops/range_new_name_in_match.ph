// stops: index out of bounds
#noinline
fn f(c: u64, o: Option<u64>, t: &[u64; 16]) -> u64 {
    let x: u64 = c % 8
    match o { Some(x) => { return t[x] }, None => { return t[x] } }
}
fn main() { let t: [u64; 16] = [1; 16]
 println("{}", f(3, Some(200), &t)) }
