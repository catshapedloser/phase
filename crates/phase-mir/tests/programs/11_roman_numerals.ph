fn rval(c: u8) -> i64 {
  let rv = [1, 5, 10, 50, 100, 500, 1000]
  let k = index_str(upper_byte(c), "IVXLCDM")
  if k >= 0 { rv[k] } else { 0 }
}
let vals = [1000, 900, 500, 400, 100, 90, 50, 40, 10, 9, 5, 4, 1]
let syms = ["M", "CM", "D", "CD", "C", "XC", "L", "XL", "X", "IX", "V", "IV", "I"]
for l in trimmed_lines() {
  if is_digit(l[0]) {
    let mut n = parse_int(l)
    print("{l} -> ")
    for k in 0..13 {
      while n >= vals[k] {
        print("{syms[k]}")
        n -= vals[k]
      }
    }
    println("")
  } else {
    let mut tot = 0
    for j in 0..l.len {
      let v = rval(l[j])
      tot += if j + 1 < l.len && v < rval(l[j + 1]) { -v } else { v }
    }
    println("{l} -> {tot}")
  }
}
