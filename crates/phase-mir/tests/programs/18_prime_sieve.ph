let xs = stdin_nums()
for idx in 0..xs.len {
  let n = xs[idx]
  let mut p = tensor<bool>[max(n + 1, 2)](true)
  let mut k = 2
  while k * k <= n {
    if p[k] {
      let mut m = k * k
      while m <= n {
        p[m] = false
        m += k
      }
    }
    k += 1
  }
  let mut cnt = 0
  let mut tot = 0
  let mut mx = 0
  for i in 2..=n {
    if p[i] {
      cnt += 1
      tot += i
      mx = i
    }
  }
  println("{n}: count={cnt} sum={tot} max={mx}")
}
