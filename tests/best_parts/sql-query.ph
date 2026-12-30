// SQL | ask a question of a table, in the language
// prints: 2 90
struct Sale { row: i64, price: i64 }
let sales = [Sale(1, 40), Sale(2, 10), Sale(1, 50)]
let q = select count(), sum(price) from sales where row == 1
println("{q.count} {q.sum}")
