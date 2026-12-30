// SQL | the same question as a chain over records
// prints: 90
struct Sale { row: i64, price: i64 }
let mut sales = []
sales.push(Sale(1, 40))
sales.push(Sale(2, 10))
sales.push(Sale(1, 50))
println("{sales.filter(|s| s.row == 1).map(|s| s.price).sum()}")
