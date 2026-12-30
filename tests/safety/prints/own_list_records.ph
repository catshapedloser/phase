// prints: 20 3.5 zed p0 19 9 1
struct Sale { name: tensor<u8>[0], row: i64, price: f64, paid: bool }
let mut xs = []
for i in 0..20 { xs.push(Sale(format("p{i % 3}"), i, 2.5 * i as f64, i % 2 == 0)) }
let n = xs.len()
xs[1].price += 1.0
xs[2].name = "zed"
let az = xs.sorted_by(|s| s.name)
let last = xs.pop()
println("{n} {xs[1].price} {xs[2].name} {az[0].name} {last.row} {xs.filter(|s| s.paid).len() - 1} {xs.map(|s| s.row)[1]}")
