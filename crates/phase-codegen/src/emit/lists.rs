//! Lists as people write them: `total([1, 2])` with no `&`, and `for x in xs` over a list that grows.

use super::*;

impl FnEmitter<'_> {
    /// A read-only view of the array `expr`, when the parameter takes one. `None` for the rest.
    pub(super) fn lend_array(
        &mut self,
        expr: &Expr,
        param: Option<&ValType>,
    ) -> Result<Option<IrVal>, CodegenError> {
        let Some(want) = param else { return Ok(None) };
        if let ExprKind::Unary { op: UnaryOp::Ref, expr: text } = &expr.kind {
            let takes_text = match want {
                ValType::Str | ValType::Slice { is_mut: false, .. } => true,
                ValType::Ref { is_mut: false, inner } => matches!(inner.as_ref(), ValType::Slice { .. }),
                _ => false,
            };
            if takes_text && matches!(self.hir.node_types.get(&text.id), Some(HirType::Str)) {
                let Some(view) = self.emit_expr(text, Some(want))? else { return Ok(None) };
                return Ok(Some(self.coerce(view, want)));
            }
        }
        let reads_slice = match want {
            ValType::Ref { is_mut: false, inner } => matches!(inner.as_ref(), ValType::Slice { .. }),
            ValType::Slice { is_mut: false, .. } => true,
            _ => false,
        };
        if !reads_slice || !matches!(self.hir.node_types.get(&expr.id), Some(HirType::Array { .. })) {
            return Ok(None);
        }
        let borrowed = Expr {
            id: expr.id,
            span: expr.span,
            kind: ExprKind::Unary { op: UnaryOp::Ref, expr: Box::new(expr.clone()) },
        };
        let Some(view) = self.emit_expr(&borrowed, Some(want))? else { return Ok(None) };
        Ok(Some(self.coerce(view, want)))
    }

    /// `sum(xs)` that the checker took for `xs.sum()`: the function to run, and `xs`.
    pub(super) fn called_as_a_method(&self, call: NodeId, args: &[Arg]) -> Option<(String, Expr)> {
        let function = self.hir.resolved_method_calls.get(&call)?.clone();
        let first = &args.first()?.value;
        let xs = match &first.kind {
            ExprKind::Unary { op: UnaryOp::Ref, expr } => expr.as_ref(),
            _ => first,
        };
        Some((function, xs.clone()))
    }

    /// Where the numbers of a `VecI64` or `VecF64` are, how many there are and their type.
    /// Stops the program if the list says it holds more than it has room for.
    pub(super) fn number_list_view(&mut self, list: &IrVal, line: u32) -> Option<(String, String, ValType)> {
        let (name, by_ref) = match &list.ty {
            ValType::Struct(name) => (name.clone(), false),
            ValType::Ref { inner, .. } => match inner.as_ref() {
                ValType::Struct(name) => (name.clone(), true),
                _ => return None,
            },
            _ => return None,
        };
        if name != "VecI64" && name != "VecF64" {
            return None;
        }
        let layout = self.mod_emit.tctx.structs.get(&name)?.clone();
        let place = |wanted: &str| {
            let at = layout.fields.iter().position(|(field, _)| field == wanted)?;
            Some((layout.field_ir_index(at), layout.fields[at].1.clone()))
        };
        let (data_at, data_ty) = place("data")?;
        let (n_at, n_ty) = place("n")?;
        let ValType::Tensor { elem, .. } = &data_ty else { return None };
        let elem = elem.as_ref().clone();

        let list_ir = self.mod_emit.tctx.ir_mem_ty(&ValType::Struct(name));
        let data_ir = self.mod_emit.tctx.ir_mem_ty(&data_ty);
        let whole = if by_ref {
            let loaded = self.next_reg("nl_ld");
            self.emit_line(format!("{loaded} = load {list_ir}, ptr {}", list.reg));
            loaded
        } else {
            list.reg.clone()
        };
        let (data, ptr, room, n) =
            (self.next_reg("nl_data"), self.next_reg("nl_ptr"), self.next_reg("nl_room"), self.next_reg("nl_n"));
        self.emit_line(format!("{data} = extractvalue {list_ir} {whole}, {data_at}"));
        self.emit_line(format!("{ptr} = extractvalue {data_ir} {data}, 0"));
        self.emit_line(format!("{room} = extractvalue {data_ir} {data}, 1"));
        self.emit_line(format!("{n} = extractvalue {list_ir} {whole}, {n_at}"));
        let usize_ty = self.usize_ty();
        let n = self.coerce(IrVal { reg: n, ty: n_ty }, &usize_ty).reg;

        let uty = self.usize_ir();
        let fits = self.next_reg("nl_fits");
        let (ok, bad) = (self.next_bb("nl_ok"), self.next_bb("nl_bad"));
        self.emit_line(format!("{fits} = icmp ule {uty} {n}, {room}"));
        self.emit_line(format!("br i1 {fits}, label %{ok}, label %{bad}"));
        self.start_bb(&bad);
        self.emit_trap("the list says it holds more than it has room for", line);
        self.start_bb(&ok);
        Some((ptr, n, elem))
    }
}
