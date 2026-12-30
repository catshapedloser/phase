let order = "latte, 2, 4.50"
let part = order.split(", ")
let cups = part[1].int()
if cups < 1 { stop("How many? {part[1]} is not a number of cups") }
let label = format("{part[0].upper()} x{cups}")
println("{label}: ${part[2].float() * cups as f64:.2}")
