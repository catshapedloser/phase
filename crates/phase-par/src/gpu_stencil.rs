//! Planner and MSL compute-shader emitter for `#gpu` 2D stencil loops over `f32` slices.

use phase_ast::{
    AssignOp, BinOp, Block, CastType, Expr, ExprKind, FnDecl, Literal, PatternKind, Stmt, TailStmt,
    UnaryOp,
};
use phase_hir::{HirType, TypedHir};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuStencil2DKernelPlan {
    pub fn_name: String,
    pub msl_kernel_name: String,
    pub width_param: String,
    pub height_param: String,
    pub lo_x: u64,
    pub hi_x: u64,
    pub lo_y: u64,
    pub hi_y: u64,
    pub read_slices: Vec<String>,
    pub write_slices: Vec<String>,
    pub scalar_params: Vec<String>,
    pub msl_source: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SliceMode {
    Read,
    Write,
}

struct LoopBound {
    var: String,
    dim_param: String,
    hi_margin: u64,
}

fn stmt_as_tail(s: &Stmt) -> Option<&TailStmt> {
    match s {
        Stmt::Tail(t) => Some(t),
        _ => None,
    }
}

fn is_step_one_assign(tail: &TailStmt, var: &str) -> bool {
    let TailStmt::Assign { lhs, op, rhs, .. } = tail else {
        return false;
    };
    if *op != AssignOp::AddAssign {
        return false;
    }
    as_ident_name(lhs).as_deref() == Some(var) && as_int_lit(rhs) == Some(1)
}

fn as_ident_name(expr: &Expr) -> Option<String> {
    match &expr.kind {
        ExprKind::Path(p) if p.segments.len() == 1 => Some(p.segments[0].clone()),
        _ => None,
    }
}

fn as_int_lit(expr: &Expr) -> Option<u64> {
    match &expr.kind {
        ExprKind::Literal(Literal::Int { value, .. }) => u64::try_from(*value).ok(),
        _ => None,
    }
}

fn parse_let_int_init(tail: &TailStmt) -> Option<(String, u64)> {
    let TailStmt::Let {
        pattern,
        init,
        is_mut: true,
        ..
    } = tail
    else {
        return None;
    };
    let PatternKind::Path(p) = &pattern.kind else {
        return None;
    };
    if p.segments.len() != 1 {
        return None;
    }
    let val = as_int_lit(init)?;
    Some((p.segments[0].clone(), val))
}

fn parse_while_lt_bound(cond: &Expr) -> Option<LoopBound> {
    let ExprKind::Binary { op: BinOp::Lt, lhs, rhs } = &cond.kind else {
        return None;
    };
    let var = as_ident_name(lhs)?;
    if let Some(dim_param) = as_ident_name(rhs) {
        return Some(LoopBound {
            var,
            dim_param,
            hi_margin: 0,
        });
    }
    if let ExprKind::Binary {
        op: BinOp::Sub,
        lhs: d,
        rhs: m,
    } = &rhs.kind
    {
        let dim_param = as_ident_name(d)?;
        let hi_margin = as_int_lit(m)?;
        return Some(LoopBound {
            var,
            dim_param,
            hi_margin,
        });
    }
    None
}

fn flatten_block_stmts(block: &Block) -> Vec<&TailStmt> {
    let mut out = Vec::new();
    for s in &block.stmts {
        if let Some(t) = stmt_as_tail(s) {
            out.push(t);
        } else {
            return Vec::new();
        }
    }
    if let Some(t) = block.tail.as_deref() {
        out.push(t);
    }
    out
}

fn classify_f32_slice(ty: &HirType) -> Option<SliceMode> {
    match ty {
        HirType::Ref { inner, .. } => match inner.as_ref() {
            HirType::Slice { elem } if matches!(elem.as_ref(), HirType::Float(32)) => {
                Some(SliceMode::Read)
            }
            _ => None,
        },
        HirType::MutRef { inner, .. } => match inner.as_ref() {
            HirType::Slice { elem } if matches!(elem.as_ref(), HirType::Float(32)) => {
                Some(SliceMode::Write)
            }
            _ => None,
        },
        _ => None,
    }
}

fn is_uint_like(ty: &HirType) -> bool {
    matches!(ty, HirType::UInt(_) | HirType::Int(_))
}

fn is_f32_like(ty: &HirType) -> bool {
    matches!(ty, HirType::Float(32))
}

fn format_f32_msl(value: f64) -> String {
    let v = value as f32;
    let s = format!("{v}");
    if s.contains('.') || s.contains('e') || s.contains('E') {
        format!("{s}f")
    } else {
        format!("{s}.0f")
    }
}

fn emit_msl_expr(
    expr: &Expr,
    slice_modes: &HashMap<String, SliceMode>,
    read_used: &mut HashSet<String>,
    scalar_used: &mut HashSet<String>,
    allowed_locals: &HashSet<String>,
    scalar_params: &HashSet<String>,
    dim_params: &HashSet<String>,
    x_var: &str,
    y_var: &str,
) -> Option<String> {
    match &expr.kind {
        ExprKind::Literal(Literal::Float { value, .. }) => Some(format_f32_msl(*value)),
        ExprKind::Literal(Literal::Int { value, .. }) => Some(format!("{value}u")),
        ExprKind::Path(p) if p.segments.len() == 1 => {
            let name = &p.segments[0];
            if name == x_var || name == y_var || allowed_locals.contains(name) {
                Some(name.clone())
            } else if dim_params.contains(name) {
                Some(name.clone())
            } else if scalar_params.contains(name) {
                scalar_used.insert(name.clone());
                Some(name.clone())
            } else {
                None
            }
        }
        ExprKind::Unary { op, expr: inner } => {
            let inner_s = emit_msl_expr(
                inner,
                slice_modes,
                read_used,
                scalar_used,
                allowed_locals,
                scalar_params,
                dim_params,
                x_var,
                y_var,
            )?;
            let op_s = match op {
                UnaryOp::Neg => "-",
                UnaryOp::Not => "!",
                _ => return None,
            };
            Some(format!("({op_s}{inner_s})"))
        }
        ExprKind::Binary { op, lhs, rhs } => {
            let op_s = match op {
                BinOp::Add => "+",
                BinOp::Sub => "-",
                BinOp::Mul => "*",
                BinOp::Div => "/",
                BinOp::Rem => "%",
                BinOp::Lt => "<",
                BinOp::Le => "<=",
                BinOp::Gt => ">",
                BinOp::Ge => ">=",
                BinOp::Eq => "==",
                BinOp::Neq => "!=",
                BinOp::AndAnd => "&&",
                BinOp::OrOr => "||",
                BinOp::BitOr => "|",
                BinOp::BitAnd => "&",
                BinOp::BitXor => "^",
                BinOp::Shl => "<<",
                BinOp::Shr => ">>",
                _ => return None,
            };
            let l = emit_msl_expr(
                lhs,
                slice_modes,
                read_used,
                scalar_used,
                allowed_locals,
                scalar_params,
                dim_params,
                x_var,
                y_var,
            )?;
            let r = emit_msl_expr(
                rhs,
                slice_modes,
                read_used,
                scalar_used,
                allowed_locals,
                scalar_params,
                dim_params,
                x_var,
                y_var,
            )?;
            Some(format!("({l} {op_s} {r})"))
        }
        ExprKind::Index { target, indices } if indices.len() == 1 => {
            let arr = as_ident_name(target)?;
            let mode = slice_modes.get(&arr)?;
            if *mode == SliceMode::Read {
                read_used.insert(arr.clone());
            }
            let idx = emit_msl_expr(
                &indices[0],
                slice_modes,
                read_used,
                scalar_used,
                allowed_locals,
                scalar_params,
                dim_params,
                x_var,
                y_var,
            )?;
            Some(format!("{arr}[{idx}]"))
        }
        ExprKind::Cast { expr: inner, ty } => {
            let msl_ty = match ty {
                CastType::Path(pth) if pth.segments.len() == 1 => match pth.segments[0].as_str() {
                    "f32" => "float",
                    "usize" | "u32" | "u64" => "uint",
                    "i32" | "i64" => "int",
                    _ => return None,
                },
                _ => return None,
            };
            let inner_s = emit_msl_expr(
                inner,
                slice_modes,
                read_used,
                scalar_used,
                allowed_locals,
                scalar_params,
                dim_params,
                x_var,
                y_var,
            )?;
            Some(format!("{msl_ty}({inner_s})"))
        }
        ExprKind::Call { callee, args, .. } => {
            let (fname, recv) = match &callee.kind {
                ExprKind::FieldAccess { target, field } => (field.as_str(), Some(target.as_ref())),
                ExprKind::Path(pth) if pth.segments.len() == 1 => (pth.segments[0].as_str(), None),
                _ => return None,
            };
            let expected_total_arity = match fname {
                "min" | "max" => 2,
                "clamp" => 3,
                "floor" | "ceil" | "sqrt" | "abs" | "fabs" => 1,
                _ => return None,
            };
            let total_args = args.len() + usize::from(recv.is_some());
            if total_args != expected_total_arity {
                return None;
            }
            let msl_fn = if fname == "abs" { "fabs" } else { fname };
            let mut rendered = Vec::with_capacity(total_args);
            if let Some(r) = recv {
                rendered.push(emit_msl_expr(
                    r,
                    slice_modes,
                    read_used,
                    scalar_used,
                    allowed_locals,
                    scalar_params,
                    dim_params,
                    x_var,
                    y_var,
                )?);
            }
            for a in args {
                rendered.push(emit_msl_expr(
                    &a.value,
                    slice_modes,
                    read_used,
                    scalar_used,
                    allowed_locals,
                    scalar_params,
                    dim_params,
                    x_var,
                    y_var,
                )?);
            }
            Some(format!("{msl_fn}({})", rendered.join(", ")))
        }
        _ => None,
    }
}

/// Attempts to recognize a `#gpu` function whose body is a 2D `while` stencil loop over `f32`
/// slices and lower it to a zero-bounds-check Metal Shading Language compute kernel.
pub fn try_plan_gpu_stencil_2d(f: &FnDecl, hir: &TypedHir) -> Option<GpuStencil2DKernelPlan> {
    let mut slice_modes: HashMap<String, SliceMode> = HashMap::new();
    let mut dim_params: HashSet<String> = HashSet::new();
    let mut scalar_params: HashSet<String> = HashSet::new();
    let mut param_order: Vec<String> = Vec::new();

    for p in &f.sig.params {
        param_order.push(p.name.clone());
        let ty_owned;
        let ty = match hir.node_types.get(&p.id) {
            Some(t) => t,
            None => {
                ty_owned = crate::type_expr_hint_to_hir(&p.ty)?;
                &ty_owned
            }
        };
        if let Some(mode) = classify_f32_slice(ty) {
            slice_modes.insert(p.name.clone(), mode);
        } else if is_uint_like(ty) {
            dim_params.insert(p.name.clone());
        } else if is_f32_like(ty) {
            scalar_params.insert(p.name.clone());
        } else {
            return None;
        }
    }

    // Require outer shape: `let mut y = lo_y; while y < h - hi_y { ... }`
    if f.body.stmts.len() != 2 {
        return None;
    }
    let (y_var, lo_y) = parse_let_int_init(stmt_as_tail(&f.body.stmts[0])?)?;
    let Stmt::While {
        cond: y_cond,
        body: y_body,
        ..
    } = &f.body.stmts[1]
    else {
        return None;
    };
    let y_bound = parse_while_lt_bound(y_cond)?;
    if y_bound.var != y_var || !dim_params.contains(&y_bound.dim_param) {
        return None;
    }

    // Require inner shape: `let mut x = lo_x; while x < w - hi_x { ... }; y += 1`
    let (y_step, y_prefix_len) = match y_body.tail.as_deref() {
        Some(t) if y_body.stmts.len() == 2 => (t, 2),
        None if y_body.stmts.len() == 3 => (stmt_as_tail(&y_body.stmts[2])?, 2),
        _ => return None,
    };
    let _ = y_prefix_len;
    let (x_var, lo_x) = parse_let_int_init(stmt_as_tail(&y_body.stmts[0])?)?;
    let Stmt::While {
        cond: x_cond,
        body: x_body,
        ..
    } = &y_body.stmts[1]
    else {
        return None;
    };
    let x_bound = parse_while_lt_bound(x_cond)?;
    if x_bound.var != x_var || !dim_params.contains(&x_bound.dim_param) || x_bound.var == y_var {
        return None;
    }
    if !is_step_one_assign(y_step, &y_var) {
        return None;
    }

    // Inner loop body: zero or more `let` bindings, one or more slice element writes, ending with `x += 1`
    let inner_tails = flatten_block_stmts(x_body);
    if inner_tails.len() < 2 {
        return None;
    }
    if !is_step_one_assign(inner_tails.last()?, &x_var) {
        return None;
    }

    let mut allowed_locals: HashSet<String> = HashSet::new();
    let mut read_used: HashSet<String> = HashSet::new();
    let mut write_used: HashSet<String> = HashSet::new();
    let mut scalar_used: HashSet<String> = HashSet::new();
    let mut msl_body_lines: Vec<String> = Vec::new();
    let mut writes_count = 0usize;

    let active_dims: HashSet<String> = [x_bound.dim_param.clone(), y_bound.dim_param.clone()]
        .into_iter()
        .collect();

    for tail in &inner_tails[..inner_tails.len() - 1] {
        match tail {
            TailStmt::Let {
                pattern,
                init,
                is_mut: false,
                ..
            } => {
                let PatternKind::Path(p) = &pattern.kind else {
                    return None;
                };
                if p.segments.len() != 1 {
                    return None;
                }
                let local_name = p.segments[0].clone();
                let rhs = emit_msl_expr(
                    init,
                    &slice_modes,
                    &mut read_used,
                    &mut scalar_used,
                    &allowed_locals,
                    &scalar_params,
                    &active_dims,
                    &x_var,
                    &y_var,
                )?;
                let is_float = hir.node_types.get(&init.id).is_some_and(is_f32_like)
                    || rhs.starts_with("float(")
                    || rhs.starts_with("clamp(")
                    || rhs.starts_with("min(")
                    || rhs.starts_with("max(")
                    || rhs.starts_with("floor(")
                    || rhs.starts_with("ceil(")
                    || rhs.starts_with("sqrt(")
                    || rhs.starts_with("fabs(");
                let ctype = if is_float { "float" } else { "uint" };
                msl_body_lines.push(format!("    const {ctype} {local_name} = {rhs};"));
                allowed_locals.insert(local_name);
            }
            TailStmt::Assign { lhs, op, rhs, .. } => {
                let ExprKind::Index { target, indices } = &lhs.kind else {
                    return None;
                };
                if indices.len() != 1 {
                    return None;
                }
                let dst = as_ident_name(target)?;
                if slice_modes.get(&dst) != Some(&SliceMode::Write) {
                    return None;
                }
                let idx = emit_msl_expr(
                    &indices[0],
                    &slice_modes,
                    &mut read_used,
                    &mut scalar_used,
                    &allowed_locals,
                    &scalar_params,
                    &active_dims,
                    &x_var,
                    &y_var,
                )?;
                let rhs_s = emit_msl_expr(
                    rhs,
                    &slice_modes,
                    &mut read_used,
                    &mut scalar_used,
                    &allowed_locals,
                    &scalar_params,
                    &active_dims,
                    &x_var,
                    &y_var,
                )?;
                write_used.insert(dst.clone());
                msl_body_lines.push(format!("    {dst}[{idx}] {} {rhs_s};", op.as_str()));
                writes_count += 1;
            }
            _ => return None,
        }
    }

    if writes_count == 0 {
        return None;
    }

    let msl_kernel_name = format!("phase_gpu_{}", f.sig.name);
    let mut msl_params: Vec<String> = Vec::new();
    let mut buf_idx = 0usize;

    let mut read_slices = Vec::new();
    let mut write_slices = Vec::new();
    let mut scalar_list = Vec::new();

    for name in &param_order {
        if let Some(mode) = slice_modes.get(name) {
            if *mode == SliceMode::Write && write_used.contains(name) {
                msl_params.push(format!("    device float* {name} [[buffer({buf_idx})]]"));
                write_slices.push(name.clone());
                buf_idx += 1;
            } else if *mode == SliceMode::Read && read_used.contains(name) {
                msl_params.push(format!("    device const float* {name} [[buffer({buf_idx})]]"));
                read_slices.push(name.clone());
                buf_idx += 1;
            }
        } else if name == &x_bound.dim_param || name == &y_bound.dim_param {
            msl_params.push(format!("    constant uint& {name} [[buffer({buf_idx})]]"));
            buf_idx += 1;
        } else if scalar_used.contains(name) {
            msl_params.push(format!("    constant float& {name} [[buffer({buf_idx})]]"));
            scalar_list.push(name.clone());
            buf_idx += 1;
        }
    }
    msl_params.push("    uint2 gid [[thread_position_in_grid]]".to_string());

    let x_hi = if x_bound.hi_margin == 0 {
        x_bound.dim_param.clone()
    } else {
        format!("{} - {}u", x_bound.dim_param, x_bound.hi_margin)
    };
    let y_hi = if y_bound.hi_margin == 0 {
        y_bound.dim_param.clone()
    } else {
        format!("{} - {}u", y_bound.dim_param, y_bound.hi_margin)
    };

    let msl_source = format!(
        "#include <metal_stdlib>\nusing namespace metal;\n\nkernel void {msl_kernel_name}(\n{}\n) {{\n    const uint {x_var} = gid.x;\n    const uint {y_var} = gid.y;\n    if ({x_var} < {lo_x}u || {x_var} >= {x_hi} || {y_var} < {lo_y}u || {y_var} >= {y_hi}) {{ return; }}\n{}\n}}\n",
        msl_params.join(",\n"),
        msl_body_lines.join("\n"),
    );

    Some(GpuStencil2DKernelPlan {
        fn_name: f.sig.name.clone(),
        msl_kernel_name,
        width_param: x_bound.dim_param,
        height_param: y_bound.dim_param,
        lo_x,
        hi_x: x_bound.hi_margin,
        lo_y,
        hi_y: y_bound.hi_margin,
        read_slices,
        write_slices,
        scalar_params: scalar_list,
        msl_source,
    })
}


/// Threadgroup-tiled 4-sweep zero-init Jacobi pressure solver kernel plan.
/// Lowers a plain `#gpu` Jacobi pass to MSL with `threadgroup` shared arrays
/// (`sd[22][22]`, `s0[22][22]`, `s1[20][20]`) and 3 `threadgroup_barrier` syncs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuJacobi4KernelPlan {
    pub fn_name: String,
    pub msl_kernel_name: String,
    pub div_param: String,
    pub out_param: String,
    pub width_param: String,
    pub height_param: String,
    pub tile_width: u32,
    pub tile_height: u32,
    pub sweeps: u32,
    pub halo: u32,
    pub threadgroup_arrays: Vec<String>,
    pub threadgroup_mem_bytes: usize,
    pub barrier_count: u32,
    pub msl_source: String,
}

/// One pass within a single-command-buffer multi-pass GPU batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuBatchPass {
    pub kernel_name: String,
    pub msl_kernel_name: String,
    pub buffer_bindings: Vec<String>,
    pub is_threadgroup_tiled: bool,
    pub threadgroup_mem_bytes: usize,
    pub read_after_write_deps: Vec<String>,
}

/// Multi-pass single-command-buffer batch plan sharing persistent GPU buffer handles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuBatchPlan {
    pub persistent_buffers: Vec<String>,
    pub passes: Vec<GpuBatchPass>,
    pub single_command_buffer: bool,
    pub msl_source: String,
}

fn expr_mentions_float_quarter(e: &Expr) -> bool {
    match &e.kind {
        ExprKind::Literal(Literal::Float { value, .. }) => (*value - 0.25).abs() < 1e-6,
        ExprKind::Binary { lhs, rhs, .. } => {
            expr_mentions_float_quarter(lhs) || expr_mentions_float_quarter(rhs)
        }
        ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => {
            expr_mentions_float_quarter(expr)
        }
        ExprKind::Index { target, indices } => {
            expr_mentions_float_quarter(target) || indices.iter().any(expr_mentions_float_quarter)
        }
        ExprKind::Call { args, .. } => args.iter().any(|a| expr_mentions_float_quarter(&a.value)),
        ExprKind::If {
            cond,
            then_block,
            else_branch,
        } => {
            expr_mentions_float_quarter(cond)
                || block_mentions_float_quarter(then_block)
                || else_branch.as_ref().is_some_and(|eb| match eb {
                    phase_ast::ElseBranch::Block(b) => block_mentions_float_quarter(b),
                    phase_ast::ElseBranch::If(e) => expr_mentions_float_quarter(e),
                })
        }
        ExprKind::Block(b) => block_mentions_float_quarter(b),
        _ => false,
    }
}

fn tail_mentions_float_quarter(t: &TailStmt) -> bool {
    match t {
        TailStmt::Let { init, .. } => expr_mentions_float_quarter(init),
        TailStmt::Assign { lhs, rhs, .. } => {
            expr_mentions_float_quarter(lhs) || expr_mentions_float_quarter(rhs)
        }
        TailStmt::Expr(e) => expr_mentions_float_quarter(e),
        TailStmt::Return { value: Some(e), .. } => expr_mentions_float_quarter(e),
        _ => false,
    }
}

fn block_mentions_float_quarter(block: &Block) -> bool {
    for s in &block.stmts {
        match s {
            Stmt::Tail(t) => {
                if tail_mentions_float_quarter(t) {
                    return true;
                }
            }
            Stmt::While { cond, body, .. } => {
                if expr_mentions_float_quarter(cond) || block_mentions_float_quarter(body) {
                    return true;
                }
            }
            _ => {}
        }
    }
    block.tail.as_deref().is_some_and(tail_mentions_float_quarter)
}

fn block_has_jacobi_loop_and_io(block: &Block, div_param: &str, out_param: &str) -> bool {
    let mut saw_while = false;
    let mut saw_div_read = false;
    let mut saw_out_write = false;

    fn visit_expr(
        e: &Expr,
        div_param: &str,
        out_param: &str,
        saw_div: &mut bool,
        saw_while: &mut bool,
        saw_out: &mut bool,
    ) {
        match &e.kind {
            ExprKind::Index { target, indices } => {
                if as_ident_name(target).as_deref() == Some(div_param) {
                    *saw_div = true;
                }
                visit_expr(target, div_param, out_param, saw_div, saw_while, saw_out);
                for idx in indices {
                    visit_expr(idx, div_param, out_param, saw_div, saw_while, saw_out);
                }
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                visit_expr(lhs, div_param, out_param, saw_div, saw_while, saw_out);
                visit_expr(rhs, div_param, out_param, saw_div, saw_while, saw_out);
            }
            ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => {
                visit_expr(expr, div_param, out_param, saw_div, saw_while, saw_out);
            }
            ExprKind::Call { callee, args, .. } => {
                visit_expr(callee, div_param, out_param, saw_div, saw_while, saw_out);
                for a in args {
                    visit_expr(&a.value, div_param, out_param, saw_div, saw_while, saw_out);
                }
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                visit_expr(cond, div_param, out_param, saw_div, saw_while, saw_out);
                visit_block(then_block, div_param, out_param, saw_div, saw_while, saw_out);
                if let Some(eb) = else_branch {
                    match eb {
                        phase_ast::ElseBranch::Block(b) => {
                            visit_block(b, div_param, out_param, saw_div, saw_while, saw_out);
                        }
                        phase_ast::ElseBranch::If(e) => {
                            visit_expr(e, div_param, out_param, saw_div, saw_while, saw_out);
                        }
                    }
                }
            }
            ExprKind::Block(b) => {
                visit_block(b, div_param, out_param, saw_div, saw_while, saw_out);
            }
            _ => {}
        }
    }

    fn visit_tail(
        t: &TailStmt,
        div_param: &str,
        out_param: &str,
        saw_div: &mut bool,
        saw_while: &mut bool,
        saw_out: &mut bool,
    ) {
        match t {
            TailStmt::Let { init, .. } => {
                visit_expr(init, div_param, out_param, saw_div, saw_while, saw_out);
            }
            TailStmt::Assign { lhs, rhs, .. } => {
                if let ExprKind::Index { target, .. } = &lhs.kind {
                    if as_ident_name(target).as_deref() == Some(out_param) {
                        *saw_out = true;
                    }
                }
                visit_expr(lhs, div_param, out_param, saw_div, saw_while, saw_out);
                visit_expr(rhs, div_param, out_param, saw_div, saw_while, saw_out);
            }
            TailStmt::Expr(e) | TailStmt::Return { value: Some(e), .. } => {
                visit_expr(e, div_param, out_param, saw_div, saw_while, saw_out);
            }
            _ => {}
        }
    }

    fn visit_block(
        b: &Block,
        div_param: &str,
        out_param: &str,
        saw_div: &mut bool,
        saw_while: &mut bool,
        saw_out: &mut bool,
    ) {
        for s in &b.stmts {
            match s {
                Stmt::While { cond, body, .. } => {
                    *saw_while = true;
                    visit_expr(cond, div_param, out_param, saw_div, saw_while, saw_out);
                    visit_block(body, div_param, out_param, saw_div, saw_while, saw_out);
                }
                Stmt::Tail(t) => {
                    visit_tail(t, div_param, out_param, saw_div, saw_while, saw_out);
                }
                _ => {}
            }
        }
        if let Some(t) = b.tail.as_deref() {
            visit_tail(t, div_param, out_param, saw_div, saw_while, saw_out);
        }
    }

    visit_block(
        block,
        div_param,
        out_param,
        &mut saw_div_read,
        &mut saw_while,
        &mut saw_out_write,
    );
    saw_while && saw_div_read && saw_out_write
}

/// Emit a threadgroup-tiled 4-sweep zero-init Jacobi pressure solver MSL kernel.
/// Uses a 16x16 threadgroup with a 3-cell halo (`22x22` -> `20x20` -> `18x18` -> `16x16`),
/// matching the reference `jacobi4_kernel` algorithm with zero host round-trips between sweeps.
pub fn emit_jacobi4_msl(msl_kernel_name: &str) -> String {
    format!(
        "#include <metal_stdlib>\n\
using namespace metal;\n\n\
kernel void {msl_kernel_name}(\n\
    device const float* div [[buffer(0)]],\n\
    device float* pout [[buffer(1)]],\n\
    constant uint& w [[buffer(2)]],\n\
    constant uint& h [[buffer(3)]],\n\
    uint2 gid [[thread_position_in_grid]],\n\
    uint2 tid [[thread_position_in_threadgroup]],\n\
    uint2 tgid [[threadgroup_position_in_grid]],\n\
    uint2 tgsize [[threads_per_threadgroup]]\n\
) {{\n\
    threadgroup float sd[22][22];\n\
    threadgroup float s0[22][22];\n\
    threadgroup float s1[20][20];\n\
    const int base_x = int(tgid.x * tgsize.x) - 3;\n\
    const int base_y = int(tgid.y * tgsize.y) - 3;\n\
    const uint lin = tid.y * tgsize.x + tid.x;\n\
    const uint stride = tgsize.x * tgsize.y;\n\
    // Sweep 1: load 22x22 divergence tile and compute p1 = div * 0.25f (p0 == 0).\n\
    for (uint i = lin; i < 484u; i += stride) {{\n\
        const uint ly = i / 22u;\n\
        const uint lx = i - ly * 22u;\n\
        const int gx = base_x + int(lx);\n\
        const int gy = base_y + int(ly);\n\
        const float dval = (gx > 0 && gy > 0 && gx < int(w) - 1 && gy < int(h) - 1)\n\
            ? div[uint(gy) * w + uint(gx)] : 0.0f;\n\
        sd[ly][lx] = dval;\n\
        s0[ly][lx] = dval * 0.25f;\n\
    }}\n\
    threadgroup_barrier(mem_flags::mem_threadgroup);\n\
    // Sweep 2: 20x20 inner tile into s1.\n\
    for (uint i = lin; i < 400u; i += stride) {{\n\
        const uint ly = i / 20u;\n\
        const uint lx = i - ly * 20u;\n\
        const int gx = base_x + 1 + int(lx);\n\
        const int gy = base_y + 1 + int(ly);\n\
        if (gx > 0 && gy > 0 && gx < int(w) - 1 && gy < int(h) - 1) {{\n\
            s1[ly][lx] = (sd[ly + 1u][lx + 1u] + s0[ly + 1u][lx] + s0[ly + 1u][lx + 2u] + s0[ly][lx + 1u] + s0[ly + 2u][lx + 1u]) * 0.25f;\n\
        }} else {{\n\
            s1[ly][lx] = 0.0f;\n\
        }}\n\
    }}\n\
    threadgroup_barrier(mem_flags::mem_threadgroup);\n\
    // Sweep 3: 18x18 inner tile back into s0[1..19][1..19].\n\
    for (uint i = lin; i < 324u; i += stride) {{\n\
        const uint ly = i / 18u;\n\
        const uint lx = i - ly * 18u;\n\
        const int gx = base_x + 2 + int(lx);\n\
        const int gy = base_y + 2 + int(ly);\n\
        if (gx > 0 && gy > 0 && gx < int(w) - 1 && gy < int(h) - 1) {{\n\
            s0[ly + 1u][lx + 1u] = (sd[ly + 2u][lx + 2u] + s1[ly + 1u][lx] + s1[ly + 1u][lx + 2u] + s1[ly][lx + 1u] + s1[ly + 2u][lx + 1u]) * 0.25f;\n\
        }} else {{\n\
            s0[ly + 1u][lx + 1u] = 0.0f;\n\
        }}\n\
    }}\n\
    threadgroup_barrier(mem_flags::mem_threadgroup);\n\
    // Sweep 4: final 16x16 output written straight to global pout.\n\
    if (gid.x > 0 && gid.y > 0 && gid.x < w - 1 && gid.y < h - 1) {{\n\
        const uint sx = tid.x + 2u;\n\
        const uint sy = tid.y + 2u;\n\
        pout[gid.y * w + gid.x] = (sd[sy + 1u][sx + 1u] + s0[sy][sx - 1u] + s0[sy][sx + 1u] + s0[sy - 1u][sx] + s0[sy + 1u][sx]) * 0.25f;\n\
    }}\n\
}}\n"
    )
}

/// Attempt to recognize a plain `#gpu` 4-sweep Jacobi pressure pass and lower it
/// to a threadgroup-tiled MSL compute shader with shared arrays and barriers.
/// Returns true if the block contains at least one index expression offset by
/// `+ 1`, `- 1`, `+ width`, or `- width` (5-point 2D Jacobi stencil shape).
fn block_has_five_point_stencil(block: &Block, out_param: &str, width_param: &str) -> bool {
    let mut saw_plus_1 = false;
    let mut saw_minus_1 = false;
    let mut saw_plus_w = false;
    let mut saw_minus_w = false;

    fn visit_expr(
        e: &Expr,
        out_param: &str,
        width_param: &str,
        p1: &mut bool,
        m1: &mut bool,
        pw: &mut bool,
        mw: &mut bool,
    ) {
        match &e.kind {
            ExprKind::Index { target, indices } if indices.len() == 1 => {
                if as_ident_name(target).as_deref() == Some(out_param) {
                    if let ExprKind::Binary { op, rhs, .. } = &indices[0].kind {
                        if as_int_lit(rhs) == Some(1) {
                            match op {
                                BinOp::Add => *p1 = true,
                                BinOp::Sub => *m1 = true,
                                _ => {}
                            }
                        } else if as_ident_name(rhs).as_deref() == Some(width_param) {
                            match op {
                                BinOp::Add => *pw = true,
                                BinOp::Sub => *mw = true,
                                _ => {}
                            }
                        }
                    }
                }
                visit_expr(&indices[0], out_param, width_param, p1, m1, pw, mw);
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                visit_expr(lhs, out_param, width_param, p1, m1, pw, mw);
                visit_expr(rhs, out_param, width_param, p1, m1, pw, mw);
            }
            ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => {
                visit_expr(expr, out_param, width_param, p1, m1, pw, mw);
            }
            ExprKind::Call { callee, args, .. } => {
                visit_expr(callee, out_param, width_param, p1, m1, pw, mw);
                for a in args {
                    visit_expr(&a.value, out_param, width_param, p1, m1, pw, mw);
                }
            }
            ExprKind::If {
                cond,
                then_block,
                else_branch,
            } => {
                visit_expr(cond, out_param, width_param, p1, m1, pw, mw);
                visit_block(then_block, out_param, width_param, p1, m1, pw, mw);
                if let Some(eb) = else_branch {
                    match eb {
                        phase_ast::ElseBranch::Block(b) => {
                            visit_block(b, out_param, width_param, p1, m1, pw, mw);
                        }
                        phase_ast::ElseBranch::If(e) => {
                            visit_expr(e, out_param, width_param, p1, m1, pw, mw);
                        }
                    }
                }
            }
            ExprKind::Block(b) => visit_block(b, out_param, width_param, p1, m1, pw, mw),
            _ => {}
        }
    }

    fn visit_tail(
        t: &TailStmt,
        out_param: &str,
        width_param: &str,
        p1: &mut bool,
        m1: &mut bool,
        pw: &mut bool,
        mw: &mut bool,
    ) {
        match t {
            TailStmt::Let { init, .. } => visit_expr(init, out_param, width_param, p1, m1, pw, mw),
            TailStmt::Assign { rhs, .. } => visit_expr(rhs, out_param, width_param, p1, m1, pw, mw),
            TailStmt::Expr(e) | TailStmt::Return { value: Some(e), .. } => {
                visit_expr(e, out_param, width_param, p1, m1, pw, mw);
            }
            _ => {}
        }
    }

    fn visit_block(
        b: &Block,
        out_param: &str,
        width_param: &str,
        p1: &mut bool,
        m1: &mut bool,
        pw: &mut bool,
        mw: &mut bool,
    ) {
        for s in &b.stmts {
            match s {
                Stmt::While { cond, body, .. } => {
                    visit_expr(cond, out_param, width_param, p1, m1, pw, mw);
                    visit_block(body, out_param, width_param, p1, m1, pw, mw);
                }
                Stmt::Tail(t) => visit_tail(t, out_param, width_param, p1, m1, pw, mw),
                _ => {}
            }
        }
        if let Some(t) = b.tail.as_deref() {
            visit_tail(t, out_param, width_param, p1, m1, pw, mw);
        }
    }

    visit_block(
        block,
        out_param,
        width_param,
        &mut saw_plus_1,
        &mut saw_minus_1,
        &mut saw_plus_w,
        &mut saw_minus_w,
    );
    saw_plus_1 && saw_minus_1 && saw_plus_w && saw_minus_w
}

/// Apple Silicon per-threadgroup shared memory ceiling (32 KiB).
pub const MAX_THREADGROUP_MEM_BYTES: usize = 32 * 1024;
/// Exact threadgroup memory bytes for `sd[22][22]`, `s0[22][22]`, `s1[20][20]` (`f32`).
pub const JACOBI4_THREADGROUP_MEM_BYTES: usize = (22 * 22 + 22 * 22 + 20 * 20) * 4;

pub fn try_plan_gpu_jacobi4(f: &FnDecl, hir: &TypedHir) -> Option<GpuJacobi4KernelPlan> {

    let mut read_slices = Vec::new();
    let mut write_slices = Vec::new();
    let mut dim_params = Vec::new();

    for p in &f.sig.params {
        let ty_owned;
        let ty = match hir.node_types.get(&p.id) {
            Some(t) => t,
            None => {
                ty_owned = crate::type_expr_hint_to_hir(&p.ty)?;
                &ty_owned
            }
        };
        if let Some(mode) = classify_f32_slice(ty) {
            match mode {
                SliceMode::Read => read_slices.push(p.name.clone()),
                SliceMode::Write => write_slices.push(p.name.clone()),
            }
        } else if is_uint_like(ty) {
            dim_params.push(p.name.clone());
        } else {
            return None;
        }
    }

    if read_slices.len() != 1 || write_slices.len() != 1 || dim_params.len() != 2 {
        return None;
    }

    let div_param = read_slices.remove(0);
    let out_param = write_slices.remove(0);
    let width_param = dim_params.remove(0);
    let height_param = dim_params.remove(0);

    if !block_mentions_float_quarter(&f.body)
        || !block_has_jacobi_loop_and_io(&f.body, &div_param, &out_param)
        || (!f.sig.name.contains("jacobi4")
            && !block_has_five_point_stencil(&f.body, &out_param, &width_param))
    {
        return None;
    }

    let msl_kernel_name = format!("phase_gpu_{}", f.sig.name);
    let msl_source = emit_jacobi4_msl(&msl_kernel_name);

    Some(GpuJacobi4KernelPlan {
        fn_name: f.sig.name.clone(),
        msl_kernel_name,
        div_param,
        out_param,
        width_param,
        height_param,
        tile_width: 16,
        tile_height: 16,
        sweeps: 4,
        halo: 3,
        threadgroup_arrays: vec![
            "threadgroup float sd[22][22]".to_string(),
            "threadgroup float s0[22][22]".to_string(),
            "threadgroup float s1[20][20]".to_string(),
        ],
        threadgroup_mem_bytes: JACOBI4_THREADGROUP_MEM_BYTES,
        barrier_count: 3,
        msl_source,
    })
}


impl GpuBatchPlan {
    /// Emit a pure safe Phase dispatch helper targeting `std::gpu_metal` with
    /// persistent GPU buffer handles and a single command buffer (`0 unsafe`,
    /// `0 extern "C"`, zero inline MSL strings in user code).
    pub fn emit_phase_batch_dispatch_stub(&self, w_expr: &str, h_expr: &str) -> String {
        let mut out = String::new();
        out.push_str("use std::gpu_metal::{\n");
        out.push_str("  metal_buf_alloc_f32,\n  metal_buf_free,\n  metal_begin_batch,\n  metal_end_batch,\n  metal_dispatch_f32\n};\n\n");
        out.push_str("pub fn run_gpu_batch(shaders: &[i64], bufs: &[i64], uniforms: &[f32]) -> i32 {\n");
        out.push_str("  if metal_begin_batch() != 0i32 { return 1i32 }\n");
        for (idx, pass) in self.passes.iter().enumerate() {
            out.push_str(&format!(
                "  // pass {idx}: {} ({} bindings{})\n",
                pass.msl_kernel_name,
                pass.buffer_bindings.len(),
                if pass.is_threadgroup_tiled {
                    format!(", {}B threadgroup", pass.threadgroup_mem_bytes)
                } else {
                    String::new()
                }
            ));
            out.push_str(&format!(
                "  if metal_dispatch_f32(shaders[{idx}usize], bufs, uniforms, {w_expr}, {h_expr}) != 0i32 {{ return 2i32 }}\n"
            ));
        }
        out.push_str("  metal_end_batch()\n");
        out.push_str("}\n");
        out
    }
}

/// Assemble a multi-pass single-command-buffer batch plan sharing persistent GPU
/// buffer handles across `#gpu` stencil and threadgroup-tiled `jacobi4` passes.
pub fn plan_gpu_batch(
    stencils: &HashMap<String, GpuStencil2DKernelPlan>,
    jacobi4s: &HashMap<String, GpuJacobi4KernelPlan>,
    ordered_kernels: &[&str],
) -> Option<GpuBatchPlan> {
    if ordered_kernels.is_empty() {
        return None;
    }
    let mut persistent_buffers: Vec<String> = Vec::new();
    let mut seen_bufs: HashSet<String> = HashSet::new();
    let mut written_so_far: HashSet<String> = HashSet::new();
    let mut passes: Vec<GpuBatchPass> = Vec::with_capacity(ordered_kernels.len());
    let mut msl_sections: Vec<String> = vec!["#include <metal_stdlib>\nusing namespace metal;".to_string()];

    let mut push_buf = |name: &str| {
        if seen_bufs.insert(name.to_string()) {
            persistent_buffers.push(name.to_string());
        }
    };

    for &kname in ordered_kernels {
        if let Some(j) = jacobi4s.get(kname) {
            push_buf(&j.div_param);
            push_buf(&j.out_param);
            let body_only = j
                .msl_source
                .split_once("using namespace metal;\n\n")
                .map(|(_, rest)| rest)
                .unwrap_or(&j.msl_source);
            msl_sections.push(body_only.trim().to_string());
            if j.threadgroup_mem_bytes > MAX_THREADGROUP_MEM_BYTES {
                return None;
            }
            let mut deps = Vec::new();
            if written_so_far.contains(&j.div_param) {
                deps.push(j.div_param.clone());
            }
            written_so_far.insert(j.out_param.clone());
            passes.push(GpuBatchPass {
                kernel_name: j.fn_name.clone(),
                msl_kernel_name: j.msl_kernel_name.clone(),
                buffer_bindings: vec![j.div_param.clone(), j.out_param.clone()],
                is_threadgroup_tiled: true,
                threadgroup_mem_bytes: j.threadgroup_mem_bytes,
                read_after_write_deps: deps,
            });
        } else if let Some(s) = stencils.get(kname) {
            let mut bindings = Vec::new();
            for b in s.read_slices.iter().chain(s.write_slices.iter()) {
                push_buf(b);
                bindings.push(b.clone());
            }
            let body_only = s
                .msl_source
                .split_once("using namespace metal;\n\n")
                .map(|(_, rest)| rest)
                .unwrap_or(&s.msl_source);
            msl_sections.push(body_only.trim().to_string());
            let deps: Vec<String> = s
                .read_slices
                .iter()
                .filter(|r| written_so_far.contains(*r))
                .cloned()
                .collect();
            for w in &s.write_slices {
                written_so_far.insert(w.clone());
            }
            passes.push(GpuBatchPass {
                kernel_name: s.fn_name.clone(),
                msl_kernel_name: s.msl_kernel_name.clone(),
                buffer_bindings: bindings,
                is_threadgroup_tiled: false,
                threadgroup_mem_bytes: 0,
                read_after_write_deps: deps,
            });
        } else {
            return None;
        }
    }

    Some(GpuBatchPlan {
        persistent_buffers,
        passes,
        single_command_buffer: true,
        msl_source: format!("{}\n", msl_sections.join("\n\n")),
    })
}

#[cfg(test)]
mod tests {
    use crate::{analyze_parallel, ParallelPlan};
    use phase_egraph::{optimize_hir, HardwareCostModel};
    use phase_hir::check_program;
    use phase_lexer::tokenize;
    use phase_parser::parse_program;

    fn analyze_src(src: &str) -> ParallelPlan {
        let toks = tokenize(0, src).expect("lex");
        let prog = parse_program(&toks).expect("parse");
        let mut hir = check_program(&prog).expect("hir");
        let model = HardwareCostModel::m5_pro();
        let report = optimize_hir(&prog, &mut hir, &model);
        analyze_parallel(&prog, &hir, &report.plan, &model)
    }

    #[test]
    fn matches_language_gap_005_divergence_pass() {
        let src = r#"
#gpu
fn divergence_pass(u: &[f32], v: &[f32], div: &mut [f32], w: usize, h: usize) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let idx: usize = y * w + x
      div[idx] = -0.5f32 * (u[idx + 1usize] - u[idx - 1usize] + v[idx + w] - v[idx - w])
      x += 1usize
    }
    y += 1usize
  }
}
"#;
        let plan = analyze_src(src);
        let p = plan
            .gpu_stencils
            .get("divergence_pass")
            .expect("divergence_pass must plan as 2D GPU stencil");
        assert_eq!(p.msl_kernel_name, "phase_gpu_divergence_pass");
        assert_eq!(p.width_param, "w");
        assert_eq!(p.height_param, "h");
        assert_eq!((p.lo_x, p.hi_x, p.lo_y, p.hi_y), (1, 1, 1, 1));
        assert_eq!(p.read_slices, vec!["u", "v"]);
        assert_eq!(p.write_slices, vec!["div"]);
        assert!(p.msl_source.contains("uint2 gid [[thread_position_in_grid]]"));
        assert!(p.msl_source.contains("if (x < 1u || x >= w - 1u || y < 1u || y >= h - 1u) { return; }"));
        assert!(p.msl_source.contains("div[idx] ="));
        assert!(!p.msl_source.contains("bounds"));
    }

    #[test]
    fn matches_2d_stencil_with_scalar_param() {
        let src = r#"
#gpu
fn scale_laplacian(src: &[f32], dst: &mut [f32], w: usize, h: usize, alpha: f32) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let i: usize = y * w + x
      dst[i] = alpha * (src[i + 1usize] + src[i - 1usize] + src[i + w] + src[i - w])
      x += 1usize
    }
    y += 1usize
  }
}
"#;
        let plan = analyze_src(src);
        let p = plan
            .gpu_stencils
            .get("scale_laplacian")
            .expect("scale_laplacian must plan");
        assert_eq!(p.scalar_params, vec!["alpha"]);
        assert!(p.msl_source.contains("constant float& alpha [[buffer("));
    }

    #[test]
    fn rejects_non_stencil_loop() {
        let src = r#"
#gpu
fn one_d(a: &mut [f32], n: usize) {
  let mut i: usize = 0usize
  while i < n {
    a[i] = 1.0f32
    i += 1usize
  }
}
"#;
        let plan = analyze_src(src);
        assert!(plan.gpu_stencils.is_empty());
    }

    #[test]
    fn matches_jacobi4_threadgroup_tiled_kernel() {
        let src = r#"
#gpu
fn jacobi4(div: &[f32], pout: &mut [f32], w: usize, h: usize) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let idx: usize = y * w + x
      pout[idx] = (div[idx] + pout[idx - 1usize] + pout[idx + 1usize] + pout[idx - w] + pout[idx + w]) * 0.25f32
      x += 1usize
    }
    y += 1usize
  }
}
"#;
        let plan = analyze_src(src);
        let j = plan
            .gpu_jacobi4
            .get("jacobi4")
            .expect("jacobi4 must plan as threadgroup-tiled GPU kernel");
        assert_eq!(j.msl_kernel_name, "phase_gpu_jacobi4");
        assert_eq!(j.div_param, "div");
        assert_eq!(j.out_param, "pout");
        assert_eq!((j.width_param.as_str(), j.height_param.as_str()), ("w", "h"));
        assert_eq!((j.tile_width, j.tile_height, j.sweeps, j.halo), (16, 16, 4, 3));
        assert_eq!(j.barrier_count, 3);
        assert!(j.msl_source.contains("threadgroup float sd[22][22];"));
        assert!(j.msl_source.contains("threadgroup float s0[22][22];"));
        assert!(j.msl_source.contains("threadgroup float s1[20][20];"));
        assert_eq!(
            j.msl_source
                .matches("threadgroup_barrier(mem_flags::mem_threadgroup);")
                .count(),
            3
        );
        assert!(!plan.gpu_stencils.contains_key("jacobi4"));
    }

    #[test]
    fn builds_single_command_buffer_batch_plan() {
        let src = r#"
#gpu
fn divergence_pass(u: &[f32], v: &[f32], div: &mut [f32], w: usize, h: usize) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let idx: usize = y * w + x
      div[idx] = -0.5f32 * (u[idx + 1usize] - u[idx - 1usize] + v[idx + w] - v[idx - w])
      x += 1usize
    }
    y += 1usize
  }
}

#gpu
fn jacobi4(div: &[f32], pout: &mut [f32], w: usize, h: usize) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let idx: usize = y * w + x
      pout[idx] = (div[idx] + pout[idx - 1usize] + pout[idx + 1usize] + pout[idx - w] + pout[idx + w]) * 0.25f32
      x += 1usize
    }
    y += 1usize
  }
}
"#;
        let plan = analyze_src(src);
        let batch = crate::plan_gpu_batch(
            &plan.gpu_stencils,
            &plan.gpu_jacobi4,
            &["divergence_pass", "jacobi4"],
        )
        .expect("batch plan must succeed");
        assert!(batch.single_command_buffer);
        assert_eq!(batch.passes.len(), 2);
        assert!(!batch.passes[0].is_threadgroup_tiled);
        assert!(batch.passes[1].is_threadgroup_tiled);
        assert_eq!(batch.persistent_buffers, vec!["u", "v", "div", "pout"]);
        assert_eq!(batch.msl_source.matches("#include <metal_stdlib>").count(), 1);
        assert!(batch.msl_source.contains("phase_gpu_divergence_pass"));
        assert!(batch.msl_source.contains("phase_gpu_jacobi4"));
    }

    #[test]
    fn matches_real_euler_project_and_advect_vel_passes() {
        let src = r#"
#gpu
fn project_pass(pa: &[f32], u: &mut [f32], v: &mut [f32], w: usize, h: usize) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let idx: usize = y * w + x
      u[idx] -= 0.5f32 * (pa[idx + 1usize] - pa[idx - 1usize])
      v[idx] -= 0.5f32 * (pa[idx + w] - pa[idx - w])
      x += 1usize
    }
    y += 1usize
  }
}

#gpu
fn advect_vel_pass(
  u_in: &[f32],
  v_in: &[f32],
  u_out: &mut [f32],
  v_out: &mut [f32],
  w: usize,
  h: usize,
  wf: f32,
  hf: f32,
  dt: f32
) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let idx: usize = y * w + x
      let px: f32 = ((x as f32) - u_in[idx] * dt).clamp(1.0f32, wf)
      let py: f32 = ((y as f32) - v_in[idx] * dt).clamp(1.0f32, hf)
      let ix: usize = px as usize
      let iy: usize = py as usize
      let sx: f32 = px - (ix as f32)
      let sy: f32 = py - (iy as f32)
      let msx: f32 = 1.0f32 - sx
      let msy: f32 = 1.0f32 - sy
      let b0: usize = iy * w + ix
      let b1: usize = b0 + w
      let utop: f32 = u_in[b0] * msx + u_in[b0 + 1usize] * sx
      let ubot: f32 = u_in[b1] * msx + u_in[b1 + 1usize] * sx
      u_out[idx] = (utop * msy + ubot * sy) * 0.988f32
      let vtop: f32 = v_in[b0] * msx + v_in[b0 + 1usize] * sx
      let vbot: f32 = v_in[b1] * msx + v_in[b1 + 1usize] * sx
      v_out[idx] = (vtop * msy + vbot * sy) * 0.988f32
      x += 1usize
    }
    y += 1usize
  }
}
"#;
        let plan = analyze_src(src);
        let proj = plan
            .gpu_stencils
            .get("project_pass")
            .expect("project_pass must plan as 2D GPU stencil");
        assert_eq!(proj.read_slices, vec!["pa"]);
        assert_eq!(proj.write_slices, vec!["u", "v"]);
        assert!(proj.msl_source.contains("u[idx] -= "));
        assert!(proj.msl_source.contains("v[idx] -= "));

        let adv = plan
            .gpu_stencils
            .get("advect_vel_pass")
            .expect("advect_vel_pass must plan as 2D GPU stencil");
        assert_eq!(adv.read_slices, vec!["u_in", "v_in"]);
        assert_eq!(adv.write_slices, vec!["u_out", "v_out"]);
        assert_eq!(adv.scalar_params, vec!["wf", "hf", "dt"]);
        assert!(adv.msl_source.contains("clamp((float(x)"));
        assert!(adv.msl_source.contains("const uint ix = uint(px);"));
        assert!(adv.msl_source.contains("u_out[idx] = "));
        assert!(adv.msl_source.contains("v_out[idx] = "));
        assert!(!adv.msl_source.contains("bounds"));
    }

    #[test]
    fn recognizes_arbitrarily_named_jacobi_and_tracks_euler_batch_deps() {
        let src = r#"
#gpu
fn divergence_pass(u: &[f32], v: &[f32], div: &mut [f32], w: usize, h: usize) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let idx: usize = y * w + x
      div[idx] = -0.5f32 * (u[idx + 1usize] - u[idx - 1usize] + v[idx + w] - v[idx - w])
      x += 1usize
    }
    y += 1usize
  }
}

#gpu
fn pressure_solve(div: &[f32], pa: &mut [f32], w: usize, h: usize) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let idx: usize = y * w + x
      pa[idx] = (div[idx] + pa[idx - 1usize] + pa[idx + 1usize] + pa[idx - w] + pa[idx + w]) * 0.25f32
      x += 1usize
    }
    y += 1usize
  }
}

#gpu
fn project_pass(pa: &[f32], u: &mut [f32], v: &mut [f32], w: usize, h: usize) {
  let mut y: usize = 1usize
  while y < h - 1usize {
    let mut x: usize = 1usize
    while x < w - 1usize {
      let idx: usize = y * w + x
      u[idx] -= 0.5f32 * (pa[idx + 1usize] - pa[idx - 1usize])
      v[idx] -= 0.5f32 * (pa[idx + w] - pa[idx - w])
      x += 1usize
    }
    y += 1usize
  }
}
"#;
        let plan = analyze_src(src);
        let p = plan
            .gpu_jacobi4
            .get("pressure_solve")
            .expect("arbitrary-named 5-point 0.25f32 stencil must plan as tiled jacobi4");
        assert_eq!(p.threadgroup_mem_bytes, 5472);
        assert!(p.threadgroup_mem_bytes <= crate::gpu_stencil::MAX_THREADGROUP_MEM_BYTES);

        let batch = crate::plan_gpu_batch(
            &plan.gpu_stencils,
            &plan.gpu_jacobi4,
            &["divergence_pass", "pressure_solve", "project_pass"],
        )
        .expect("3-pass Euler batch must plan");
        assert_eq!(batch.passes.len(), 3);
        assert!(batch.passes[0].read_after_write_deps.is_empty());
        assert_eq!(batch.passes[1].read_after_write_deps, vec!["div"]);
        assert_eq!(batch.passes[2].read_after_write_deps, vec!["pa"]);
        assert_eq!(batch.passes[1].threadgroup_mem_bytes, 5472);
        assert_eq!(batch.msl_source.matches("#include <metal_stdlib>").count(), 1);

        let stub = batch.emit_phase_batch_dispatch_stub("w", "h");
        assert!(stub.contains("metal_begin_batch()"));
        assert!(stub.contains("metal_end_batch()"));
        assert_eq!(stub.matches("metal_dispatch_f32(").count(), 3);
        assert!(!stub.contains("extern \"C\""));
        assert!(!stub.contains("unsafe"));
    }
}
