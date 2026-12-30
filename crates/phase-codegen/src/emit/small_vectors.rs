//! `+ - * /` on a `copy struct` whose fields are all the same kind of float, such as a colour or a
//! direction. Each field goes on its own, and a plain number on either side reaches every field.
//! The checker allows exactly these pairs (`small_vectors.rs` in phase-hir).
use super::*;

impl<'a> FnEmitter<'a> {
    /// Returns `None` when neither side is a struct.
    pub(super) fn emit_small_vector_op(
        &mut self,
        op: BinOp,
        lv: &IrVal,
        rv: &IrVal,
        line: u32,
    ) -> Result<Option<IrVal>, CodegenError> {
        let vec_ty = match (&lv.ty, &rv.ty) {
            (ValType::Struct(_), _) => lv.ty.clone(),
            (_, ValType::Struct(_)) => rv.ty.clone(),
            _ => return Ok(None),
        };
        if !matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div) {
            return Ok(None);
        }
        let ValType::Struct(name) = &vec_ty else { unreachable!() };
        let layout = self.mod_emit.tctx.structs[name].clone();
        let agg = self.mod_emit.tctx.ir_ty(&vec_ty);
        let mut acc = "poison".to_string();
        for (i, (_, fty)) in layout.fields.iter().enumerate() {
            let at = layout.field_ir_index(i);
            let mut lane = |me: &mut Self, v: &IrVal| {
                if v.ty != vec_ty {
                    return me.coerce(v.clone(), fty);
                }
                let r = me.next_reg("lane");
                me.emit_line(format!("{r} = extractvalue {agg} {}, {at}", v.reg));
                IrVal { reg: r, ty: fty.clone() }
            };
            let (a, b) = (lane(self, lv), lane(self, rv));
            let v = self.emit_binop(op, a, b, line)?;
            let next = self.next_reg("vec");
            let fir = self.mod_emit.tctx.ir_ty(fty);
            self.emit_line(format!("{next} = insertvalue {agg} {acc}, {fir} {}, {at}", v.reg));
            acc = next;
        }
        Ok(Some(IrVal { reg: acc, ty: vec_ty }))
    }
}
