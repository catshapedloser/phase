// prints: 1 6
fn id<copy T>(x: T) -> T { x }
fn main() -> i32 {
if id(true) { print_i64(1) }
let a = [5i64,6i64]
print_i64(a[id(1usize)])
return 0
}
