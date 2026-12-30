// stops: integer add overflow
struct C { n: u64 }
impl C { fn jump(&mut self) { self.n = 18446744073709551615
} }
fn main() -> i32 { let mut c: C = C(n: 0)
for i in 0..4 { c.n = c.n + 1
c.jump()
}
print_i64(c.n as i64)
return 0
}
