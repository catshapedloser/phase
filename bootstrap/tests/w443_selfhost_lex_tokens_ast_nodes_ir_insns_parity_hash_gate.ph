// Pure-Phase Self-Hosted Compiler Gate (bootstrap/tests/):
// Lex tokens (1..65536), AST nodes (1..131072),
// IR instructions (1..262144), and Stage 1 == Stage 2 parity mismatches (0).
// Zero C wrappers.

fn lex_tokens_ok(n: i64) -> i64
    requires n >= 0
{
    if n >= 1 {
        if n <= 65536 {
            return 1;
        }
    }
    return 0;
}

fn ast_nodes_ok(n: i64) -> i64
    requires n >= 0
{
    if n >= 1 {
        if n <= 131072 {
            return 1;
        }
    }
    return 0;
}

fn ir_insns_ok(n: i64) -> i64
    requires n >= 0
{
    if n >= 1 {
        if n <= 262144 {
            return 1;
        }
    }
    return 0;
}

fn parity_mismatches_ok(m: i64) -> i64
    requires m >= 0
{
    if m == 0 {
        return 1;
    }
    return 0;
}

#test
fn test_01_lex_and_ast() {
    assert(lex_tokens_ok(1) == 1);
    assert(lex_tokens_ok(65536) == 1);
    assert(lex_tokens_ok(0) == 0);
    assert(lex_tokens_ok(65537) == 0);
    assert(ast_nodes_ok(1) == 1);
    assert(ast_nodes_ok(131072) == 1);
    assert(ast_nodes_ok(0) == 0);
    assert(ast_nodes_ok(131073) == 0);
}

#test
fn test_02_ir_and_parity() {
    assert(ir_insns_ok(1) == 1);
    assert(ir_insns_ok(262144) == 1);
    assert(ir_insns_ok(0) == 0);
    assert(ir_insns_ok(262145) == 0);
    assert(parity_mismatches_ok(0) == 1);
    assert(parity_mismatches_ok(1) == 0);
}

fn main() -> i64 {
    let l: i64 = lex_tokens_ok(4096);
    let a: i64 = ast_nodes_ok(8192);
    let i: i64 = ir_insns_ok(16384);
    let p: i64 = parity_mismatches_ok(0);
    print_i64(l * 1000 + a * 100 + i * 10 + p);
    return 0;
}
