// stops: index out of bounds
#noinline
fn put(x: u64, v: u8, t: &mut [u8]) {
    if t.len < 16 { return }
    let x: u8 = (x / 16) as u8
    t[x as usize] = v
}
fn main() { region r {
  let t: &mut [u8] = alloc<u8>(16) in r
  let q: &mut [u8] = alloc<u8>(1024) in r
  put(4095, 77, t)
  let mut s: u64 = 0
  for i in 0..1024 { s = s + q[i] as u64 }
  println("q changed by {}", s) } }
