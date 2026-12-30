// prints: 8 13000
fn poke(p: &mut [i32], z: i32) -> () { p[1usize] = z }
fn total(p: &[i32]) -> i64 {
  let mut acc = 0i64
  for i in 0usize..p.len { acc = acc + (p[i] as i64) }
  acc
}

pub fn main() -> i32 {
  region r {
    let base: &mut [i32] = alloc<i32>(8usize) in r
    let mut a = base[0usize..8usize]
    for i in 0usize..8usize { a[i] = (i % 5usize) as i32 }
    let c = |z| { print_i64(((a[1usize] + z) as i64)) }
    c(7i32)
    let mut acc = 0i64
    for i in 0usize..8usize { acc = acc + ((a[i] * 1000i32) as i64) }
    print_i64(acc)
  }
  0i32
}
