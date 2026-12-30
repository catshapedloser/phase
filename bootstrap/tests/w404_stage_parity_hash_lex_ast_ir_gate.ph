// Pure-Phase Self-Host Compiler Parity Gate (bootstrap/tests/):
// Stage 1 == Stage 2 hash parity, lexer token count (1..5000000),
// AST node ratio bound (1..4*tokens), and emitted IR basic block count (>= 1).
// Zero C wrappers.

fn stage_hash_parity_ok(stage1_hash: i64, stage2_hash: i64) -> i64
    requires stage1_hash >= 0
    requires stage2_hash >= 0
{
    if stage1_hash == stage2_hash {
        if stage1_hash > 0 {
            return 1;
        }
    }
    return 0;
}

fn lex_tokens_ok(tokens: i64) -> i64
    requires tokens >= 0
{
    if tokens >= 1 {
        if tokens <= 5000000 {
            return 1;
        }
    }
    return 0;
}

fn ast_nodes_ok(ast_nodes: i64, tokens: i64) -> i64
    requires ast_nodes >= 0
    requires tokens >= 1
{
    if ast_nodes >= 1 {
        if ast_nodes <= (tokens * 4) {
            return 1;
        }
    }
    return 0;
}

fn ir_blocks_ok(ir_blocks: i64) -> i64
    requires ir_blocks >= 0
{
    if ir_blocks >= 1 {
        return 1;
    }
    return 0;
}

#test
fn test_01_stage_parity_and_lex() {
    assert(stage_hash_parity_ok(42, 42) == 1);
    assert(stage_hash_parity_ok(42, 43) == 0);
    assert(stage_hash_parity_ok(0, 0) == 0);
    assert(lex_tokens_ok(1) == 1);
    assert(lex_tokens_ok(5000000) == 1);
    assert(lex_tokens_ok(0) == 0);
    assert(lex_tokens_ok(5000001) == 0);
}

#test
fn test_02_ast_and_ir() {
    assert(ast_nodes_ok(10, 5) == 1);
    assert(ast_nodes_ok(20, 5) == 1);
    assert(ast_nodes_ok(21, 5) == 0);
    assert(ast_nodes_ok(0, 5) == 0);
    assert(ir_blocks_ok(1) == 1);
    assert(ir_blocks_ok(64) == 1);
    assert(ir_blocks_ok(0) == 0);
}

fn main() -> i64 {
    let p: i64 = stage_hash_parity_ok(99123, 99123);
    let l: i64 = lex_tokens_ok(48000);
    let a: i64 = ast_nodes_ok(96000, 48000);
    let b: i64 = ir_blocks_ok(1200);
    print_i64(p * 1000 + l * 100 + a * 10 + b);
    return 0;
}
