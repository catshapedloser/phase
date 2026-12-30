let mut tot = fmap()
let mut cnt = map()
for s in lines() {
  let ps = s.words()
  if ps.n >= 2 {
    let k = get(&ps, 0)
    tot.add(k, get_float(&ps, 1))
    cnt.add(k, 1)
  }
}
for i in 0..tot.len() {
  let k = tot.key(i)
  println("{k}: {tot.val(i) / (cnt[k] as f64):.2}")
}
