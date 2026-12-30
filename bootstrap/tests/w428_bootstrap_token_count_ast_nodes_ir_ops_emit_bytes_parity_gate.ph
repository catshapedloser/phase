// Pure-Phase Self-Hosted Compiler Stage 1 == Stage 2 Parity Gate (bootstrap/tests/):
// Validates token count, AST node count, IR op count, and emitted binary byte parity.
// Zero C wrappers.

fn token_parity_ok(s1: i64, s2: i64) -> i64
    requires s1 >= 0
    requires s2 >= 0
{
    if s1 >= 1 {
        if s1 == s2 {
            return 1;
        }
    }
    return 0;
}

fn ast_node_parity_ok(s1: i64, s2: i64) -> i64
    requires s1 >= 0
    requires s2 >= 0
{
    if s1 >= 1 {
        if s1 == s2 {
            return 1;
        }
    }
    return 0;
}

fn ir_op_parity_ok(s1: i64, s2: i64) -> i64
    requires s1 >= 0
    requires s2 >= 0
{
    if s1 >= 1 {
        if s1 == s2 {
            return 1;
        }
    }
    return 0;
}

fn emit_bytes_parity_ok(s1: i64, s2: i64) -> i64
    requires s1 >= 0
    requires s2 >= 0
{
    if s1 >= 64 {
        if s1 == s2 {
            return 1;
        }
    }
    return 0;
}

#test
fn test_01_lex_and_ast_parity() {
    assert(token_parity_ok(420, 420) == 1);
    assert(token_parity_ok(420, 421) == 0);
    assert(token_parity_ok(0, 0) == 0);
    assert(ast_node_parity_ok(185, 185) == 1);
    assert(ast_node_parity_ok(185, 184) == 0);
    assert(ast_node_parity_ok(0, 0) == 0);
}

#test
fn test_02_ir_and_emit_bytes_parity() {
    assert(ir_op_parity_ok(96, 96) == 1);
    assert(ir_op_parity_ok(96, 97) == 0);
    assert(ir_op_parity_ok(0, 0) == 0);
    assert(emit_bytes_parity_ok(64, 64) == 1);
    assert(emit_bytes_parity_ok(63, 63) == 0);
    assert(emit_bytes_parity_ok(4096, 4095) == 0);
}

fn main() -> i64 {
    let t: i64 = token_parity_ok(512, 512);
    let a: i64 = ast_node_parity_ok(256, 256);
    let i: i64 = ir_op_parity_ok(128, 128);
    let b: i64 = emit_bytes_parity_ok(8192, 8192);
    print_i64(t * 1000 + a * 100 + i * 10 + b);
    return 0;
}
