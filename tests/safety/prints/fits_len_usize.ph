// prints: 0 1 2 1
fn main() -> i32 {
let s = "abc"
for i in 0..s.len { print_i64(i as i64) }
let mut i = 0usize
while i < s.len { i += 1 }
if s.len > 2 && s.len != 0 { print_i64(1) }
return 0
}
