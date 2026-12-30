// prints: 0 0
// Clearing a new table may never touch the tables next to it. Sizes sit around
// whole pages and around the size where Linux programs start to clear by page.
// Tables made earlier in the same region must keep every byte they were given.
fn next(s: &mut u64) -> usize {
  *s = wrapping_add(wrapping_mul(*s, 6364136223846793005u64), 1442695040888963407u64)
  (*s >> 33u64) as usize
}
fn size(s: &mut u64) -> usize {
  let pages = next(s) % 80
  let extra = next(s) % 5
  let kind = next(s) % 4
  if kind == 0 { return 1 + next(s) % 5000 }
  if kind == 1 { return 131072 - 2 + extra }
  if kind == 2 { return pages * 4096 + 1 + extra }
  4194304 / (1 + pages) + extra
}
fn fill(t: &mut [u8], with: u8) -> i64 {
  let mut old = 0u8
  for i in 0..t.len { old = old | t[i] }
  for i in 0..t.len { t[i] = with }
  if old == 0u8 { 0 } else { 1 }
}
fn wrong(t: &[u8], with: u8) -> i64 {
  let mut other = 0u8
  for i in 0..t.len { other = other | (t[i] ^ with) }
  if other == 0u8 { 0 } else { 1 }
}
fn work(seed: u64, rounds: i64) -> i64 {
  let mut s = seed
  let mut bad = 0i64
  for k in 0..rounds {
    region r {
      let a = alloc<u8>(size(&mut s)) in r
      bad += fill(a, 170u8)
      let b = alloc<u8>(size(&mut s)) in r
      bad += fill(b, 187u8)
      let c = alloc<u8>(size(&mut s)) in r
      bad += fill(c, 204u8)
      let d = alloc<u8>(size(&mut s)) in r
      bad += fill(d, 221u8)
      bad += wrong(a, 170u8) + wrong(b, 187u8) + wrong(c, 204u8) + wrong(d, 221u8)
    }
  }
  bad
}
fn main() -> i32 {
  print_i64(work(7u64, 200))
  region r {
    let o = alloc<i64>(4) in r
    par for i in 0..4 { o[i] = work(200u64 + i as u64, 50) }
    print_i64(o[0] + o[1] + o[2] + o[3])
  }
  0
}
