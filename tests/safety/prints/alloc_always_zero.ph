// prints: 0 0 0 0 0
// A new table is all zeros, also when its memory was used and written before:
// after a loop starts its region again, after a region closed and its memory
// went back to the pool or to the system, in small and big sizes, and in threads.
soa table Row { a: u64, b: u8, @cold c: u32 }
fn next(s: &mut u64) -> usize {
  *s = wrapping_add(wrapping_mul(*s, 6364136223846793005u64), 1442695040888963407u64)
  (*s >> 33u64) as usize
}
fn size(s: &mut u64) -> usize {
  let kind = next(s) % 16
  let r = next(s)
  if kind < 6 { return r % 200 }
  if kind < 11 { return r % 9000 }
  if kind < 15 { return r % 300000 }
  r % 3000000
}
fn used(t: &mut [u8]) -> i64 {
  let mut bad = 0u8
  for i in 0..t.len { bad = bad | t[i] }
  for i in 0..t.len { t[i] = 255u8 }
  if bad == 0u8 { 0 } else { 1 }
}
fn wide(t: &mut [u64]) -> i64 {
  let mut bad = 0u64
  for i in 0..t.len { bad = bad | t[i] }
  for i in 0..t.len { t[i] = 18446744073709551615u64 }
  if bad == 0u64 { 0 } else { 1 }
}
fn work(seed: u64, rounds: i64) -> i64 {
  let mut s = seed
  let mut bad = 0i64
  for k in 0..rounds {
    region r {
      let many = next(&mut s) % 9
      for j in 0..many {
        let a = alloc<u8>(size(&mut s)) in r
        bad += used(a)
        let b = alloc<u64>(size(&mut s) / 8) in r
        bad += wide(b)
        region inner {
          let c = alloc<u8>(size(&mut s)) in inner
          bad += used(c)
        }
      }
    }
  }
  bad
}
fn rows(rounds: usize) -> i64 {
  let mut bad = 0i64
  for k in 0..rounds {
    let n = 1 + k * 7919 % 60000
    region r {
      let mut t = Row::new(n) in r
      for i in 0..n {
        if t.a[i] != 0u64 || t.b[i] != 0u8 || t.c[i] != 0u32 { bad += 1 }
        t.a[i] = 18446744073709551615u64
        t.b[i] = 255u8
        t.c[i] = 4294967295u32
      }
    }
  }
  bad
}
fn huge() -> i64 {
  let mut bad = 0i64
  for k in 0..3 {
    region r {
      let t = alloc<u64>(5000000) in r
      bad += wide(t)
      let u = alloc<u8>(70000) in r
      bad += used(u)
    }
  }
  bad
}
// Each round takes more of the same memory: the front is used, the rest is new.
fn grow() -> i64 {
  let mut bad = 0i64
  for k in 0..6 {
    region r {
      let t = alloc<u8>(70000 + k * 10000) in r
      bad += used(t)
    }
  }
  bad
}
fn main() -> i32 {
  print_i64(grow())
  print_i64(work(1u64, 400))
  print_i64(rows(40))
  print_i64(huge())
  region r {
    let o = alloc<i64>(8) in r
    par for i in 0..8 { o[i] = work(100u64 + i as u64, 60) }
    let mut t = 0i64
    for i in 0..8 { t += o[i] }
    print_i64(t)
  }
  0
}
