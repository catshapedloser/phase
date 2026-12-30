for n in stdin().ints() {
  let mut crossed = zeros(n + 1)
  let mut primes = vec()
  for p in 2..=n {
    if crossed[p] == 1 { continue }
    primes.push(p)
    for m in p..=n / p { crossed[m * p] = 1 }
  }
  println("{n}: count={primes.n} sum={primes.sum()} max={if primes.n > 0 { primes.last() } else { 0 }}")
}
