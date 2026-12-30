// prints: 2
fn main() -> i32 {
let x = 1i64
let y = 2i64
let a = [&x, &y]
print_i64(*a[1])
return 0
}
