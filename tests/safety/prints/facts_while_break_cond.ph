// prints: 1
fn f(n: u64) -> i64 { let mut k: i64 = 0
while n < 10 { k = k + 1
break
}
let a: [i64; 3] = [7,8,9]
if n < 3 { return k
}
return a[0]
}
fn main() -> i32 { print_i64(f(2))
return 0
}
