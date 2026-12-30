let vals = [1000, 900, 500, 400, 100, 90, 50, 40, 10, 9, 5, 4, 1]
let syms = ["M", "CM", "D", "CD", "C", "XC", "L", "XL", "X", "IX", "V", "IV", "I"]
for s in stdin().words() {
  print("{s} -> ")
  let mut n = if is_digit(s[0]) { s.int() } else { 0 }
  let mut total = 0
  let mut rest = s.upper()
  for (i, v) in vals {
    if n >= v { print("{syms[i].repeat(n / v)}") }
    n = n % v
    while rest.starts_with(syms[i]) {
      total += v
      rest = rest.tail(syms[i].len)
    }
  }
  println(if total > 0 { format("{total}") } else { "" })
}
