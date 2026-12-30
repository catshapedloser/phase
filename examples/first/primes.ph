// Counts the primes below five million, using every core.
fn is_prime(n: i64) -> bool {
  if n < 2 { return false }
  let mut d = 2
  while d * d <= n {
    if n % d == 0 { return false }
    d += 1
  }
  true
}

let count = par reduce(+, 0) for n in 0..5000000 {
  if is_prime(n) { 1 } else { 0 }
}
println("{count} primes")
