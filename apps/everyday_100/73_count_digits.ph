let a = stdin()
if a.len == 0 { return }
let mut c = zeros(10)
for x in a { if is_digit(x) { c[(x - b'0') as usize] += 1 } }
println("0={c[0]} 1={c[1]} 2={c[2]} 3={c[3]} 4={c[4]} 5={c[5]} 6={c[6]} 7={c[7]} 8={c[8]} 9={c[9]}")
