// prints: 3
fn main() -> i32 {
let t = (true, 3i64)
let x = match t { (true, n) => n, _ => 0i64 }
print_i64(x)
return 0
}
