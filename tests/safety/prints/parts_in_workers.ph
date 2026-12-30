// prints: 6428 8979 11530 14081 16632 19183 21734 24285 26836 29387 31938 34489 37040 39591 42142 44693 402657 147.5
fn add(o: &mut [f64], x: &[f64]) { for i in 0..o.len { o[i] = o[i] + x[i] } }
fn half(v: &mut [f64]) -> &mut [f64] { let n = v.len / 2
  return &mut v[0..n] }
fn sum(v: &[f64]) -> f64 {
  let mut t = 0.0
  for i in 0..v.len { t += v[i] }
  t
}
fn main() -> i32 {
  region r {
    let a: &mut [f64] = alloc<f64>(1024) in r
    let o: &mut [f64] = alloc<f64>(16) in r
    for i in 0..1024 { a[i] = i as f64 }
    let v = &a[100..900]
    par for i in 0..16 {
      let w = &v[i * 50..i * 50 + 50]
      o[i] = sum(w) + w[3] + v[i]
    }
    for i in 0..16 { print_f64(o[i]) }
    add(&mut o[0..8], &a[8..16])
    let h = half(o)
    h[0] = 5.0
    add(h, &a[0..8])
    print_f64(sum(o))
    let b: &mut [f64] = alloc<f64>(8) in r
    b.copy_from(&a[20..28])
    b[2..5].fill(1.5)
    print_f64(sum(b) + sum(&b[1..4]))
  }
  0
}
