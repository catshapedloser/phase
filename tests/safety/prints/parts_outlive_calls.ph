// prints: 10505 109 10470 257 158 69 73 81 93 68 68 105493 4028 1605 20 1605 20 1605 98 50
struct Win { data: &[i64], at: usize }
enum Pack { One(&[i64]), None0 }
fn burn(n: i64) -> i64 {
  let mut t = [0i64; 64]
  for i in 0..64 { t[i] = n * 3 + i as i64 }
  if n > 0 { return t[5] % 7 + burn(n - 1) }
  t[63]
}
fn sum(v: &[i64]) -> i64 {
  let mut t = 0i64
  for i in 0..v.len { t += v[i] }
  t
}
fn tail(v: &[i64]) -> &[i64] { &v[1..v.len] }
fn same(v: &[i64]) -> &[i64] { v }
fn deep(v: &[i64], n: i64) -> &[i64] {
  if n == 0 { return v }
  deep(&v[1..v.len], n - 1)
}
fn wrap(v: &[i64], k: usize) -> Win { Win { data: &v[k..k + 3], at: k } }
fn pack(v: &[i64]) -> Pack { let w = &v[2..6]
  return Pack::One(w) }
fn maybe(v: &[i64], k: usize) -> Option<&[i64]> {
  if k > 3 { return None }
  let w = &v[k..k + 2]
  Some(w)
}
fn shrink(v: &[i64]) -> i64 {
  let mut w = v
  let mut t = 0i64
  while w.len > 1 {
    let old = w
    w = &w[1..w.len]
    t += old[0] * 10 + w[0] + old.len as i64
  }
  t
}
fn main() -> i32 {
  region r {
    let a: &mut [i64] = alloc<i64>(32) in r
    for i in 0..32 { a[i] = (i * i) as i64 }
    let t1 = tail(a)
    let x = burn(9)
    print_i64(x + sum(t1))
    let t2 = tail(tail(t1))
    print_i64(burn(4) + t2[0] + t2.len as i64)
    let d = deep(a, 7)
    print_i64(burn(4) + d[0] + d.len as i64 + sum(d))
    let w = wrap(a, 4)
    let w2 = wrap(a, 9)
    print_i64(burn(5) + sum(w.data) + w2.data[1] + w.data.len as i64)
    let p = pack(a)
    let q = burn(6)
    match p {
      Pack::One(v) => { print_i64(q + sum(v) + v[3]) },
      Pack::None0 => { print_i64(0) }
    }
    for k in 0..6usize {
      let m = maybe(a, k)
      let z = burn(3)
      match m {
        Some(v) => { print_i64(z + v[0] + v[1]) },
        None => { print_i64(z) }
      }
    }
    print_i64(shrink(a))
    print_i64(shrink(&a[5..12]))
    let mut e = &a[0..4]
    let mut f = &a[4..9]
    for k in 0..5 {
      let g = e
      e = f
      f = g
      print_i64(e[0] * 100 + f[0] + e.len as i64)
    }
    let c = if e.len > 4 { &a[1..3] } else { &a[7..9] }
    let s = same(c)
    print_i64(burn(2) + c[1] + s[0] + sum(same(&a[3..5])))
    print_i64(sum(&a[2..9][1..4]))
  }
  0
}
