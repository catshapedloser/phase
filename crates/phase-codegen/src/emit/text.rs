//! Turning values into text, for the `print` family and for `format("...")`.
//!
//! Numbers become text in a small buffer on the stack, as a `{ ptr, len }` view, the layout `str`
//! has. `println` writes that view out. `format` measures all its pieces first, allocates once and
//! copies, so it needs no growing buffer and no state shared between threads.
use super::*;
use phase_ast::fmt_spec::{FormatKind, TemplatePart, parse_template};

/// Room for 64 binary digits, padded, with a sign.
const INT_ROOM: u64 = 128;
/// A fixed f64 needs a sign, 309 digits, a point, up to 18 places and a closing NUL.
const FLOAT_ROOM: u64 = 352;

impl ModuleEmitter {
    /// Defines the function that puts the parts of a line together and writes them out at once.
    fn ensure_say_views(&mut self) {
        if !self.declared_externs.insert("__phase_say_views".to_string()) {
            return;
        }
        let uty = self.tctx.target.usize_ir_ty();
        let text = self.text_ty();
        let memcpy = self.memcpy_intrinsic();
        self.fn_defs.push(format!(
            "define internal void @__phase_say_out(ptr %ptr, {uty} %len, i1 %to_stderr) #0 {{\n\
entry:\n\
  br i1 %to_stderr, label %do_err, label %do_out\n\
do_err:\n\
  %rc_e = call i64 @phase_write_stderr_bytes(ptr %ptr, {uty} %len)\n\
  ret void\n\
do_out:\n\
  %rc_o = call i64 @phase_write_stdout_bytes(ptr %ptr, {uty} %len)\n\
  ret void\n\
}}"
        ));
        self.fn_defs.push(format!(
            "define internal void @__phase_say_views(ptr %views, {uty} %n, i1 %to_stderr) noinline #0 {{\n\
entry:\n\
  %line = alloca [{LINE_ROOM} x i8], align 1\n\
  br label %loop\n\
loop:\n\
  %i = phi {uty} [ 0, %entry ], [ %i_next, %next ]\n\
  %used = phi {uty} [ 0, %entry ], [ %used_next, %next ]\n\
  %done = icmp eq {uty} %i, %n\n\
  br i1 %done, label %finish, label %part\n\
part:\n\
  %view = getelementptr inbounds {text}, ptr %views, {uty} %i\n\
  %whole = load {text}, ptr %view\n\
  %ptr = extractvalue {text} %whole, 0\n\
  %len = extractvalue {text} %whole, 1\n\
  %left = sub {uty} {LINE_ROOM}, %used\n\
  %fits = icmp ule {uty} %len, %left\n\
  br i1 %fits, label %copy, label %full\n\
full:\n\
  %some = icmp ne {uty} %used, 0\n\
  br i1 %some, label %make_room, label %size_check\n\
make_room:\n\
  call void @__phase_say_out(ptr %line, {uty} %used, i1 %to_stderr)\n\
  br label %size_check\n\
size_check:\n\
  %small = icmp ule {uty} %len, {LINE_ROOM}\n\
  br i1 %small, label %copy, label %direct\n\
direct:\n\
  call void @__phase_say_out(ptr %ptr, {uty} %len, i1 %to_stderr)\n\
  br label %next\n\
copy:\n\
  %at = phi {uty} [ %used, %part ], [ 0, %size_check ]\n\
  %to = getelementptr inbounds i8, ptr %line, {uty} %at\n\
  call void @{memcpy}(ptr %to, ptr %ptr, {uty} %len, i1 false)\n\
  %sum = add {uty} %at, %len\n\
  br label %next\n\
next:\n\
  %used_next = phi {uty} [ %sum, %copy ], [ 0, %direct ]\n\
  %i_next = add {uty} %i, 1\n\
  br label %loop\n\
finish:\n\
  %rest = icmp ne {uty} %used, 0\n\
  br i1 %rest, label %say_rest, label %out\n\
say_rest:\n\
  call void @__phase_say_out(ptr %line, {uty} %used, i1 %to_stderr)\n\
  br label %out\n\
out:\n\
  ret void\n\
}}"
        ));
    }

    pub(super) fn ensure_fmt_write_int(&mut self) {
        self.ensure_fmt_int_text();
        self.fmt_writer(
            "__phase_fmt_write_int",
            "i64 %val, i1 %is_signed, i32 %base, i1 %upper, i32 %min_width",
            &format!(
                "  %buf = alloca [{INT_ROOM} x i8], align 1\n  %text = call {{text}} @__phase_fmt_int_text(ptr %buf, i64 %val, i1 %is_signed, i32 %base, i1 %upper, i32 %min_width)"
            ),
        );
    }

    pub(super) fn ensure_fmt_write_f64(&mut self) {
        self.ensure_fmt_f64_text();
        self.fmt_writer(
            "__phase_fmt_write_f64",
            "double %val, i32 %prec",
            &format!(
                "  %buf = alloca [{FLOAT_ROOM} x i8], align 1\n  %text = call {{text}} @__phase_fmt_f64_text(ptr %buf, double %val, i32 %prec)"
            ),
        );
    }

    pub(super) fn ensure_fmt_write_bool(&mut self) {
        self.ensure_fmt_bool_text();
        self.fmt_writer(
            "__phase_fmt_write_bool",
            "i1 %val",
            "  %text = call {text} @__phase_fmt_bool_text(i1 %val)",
        );
    }

    /// `{text}` in a body stands for the type of a view, `{ ptr, usize }`.
    fn text_ty(&self) -> String {
        format!("{{ ptr, {} }}", self.tctx.target.usize_ir_ty())
    }

    /// Defines a function that makes one value into text and writes it to the output or error output.
    fn fmt_writer(&mut self, name: &str, params: &str, make_text: &str) {
        if !self.declared_externs.insert(name.to_string()) {
            return;
        }
        let uty = self.tctx.target.usize_ir_ty();
        let text = self.text_ty();
        let make_text = make_text.replace("{text}", &text);
        let ir = format!(
            "define internal void @{name}({params}, i1 %to_stderr) #0 {{\n\
entry:\n\
{make_text}\n\
  %ptr = extractvalue {text} %text, 0\n\
  %len = extractvalue {text} %text, 1\n\
  br i1 %to_stderr, label %do_err, label %do_out\n\
do_err:\n\
  %rc_e = call i64 @phase_write_stderr_bytes(ptr %ptr, {uty} %len)\n\
  ret void\n\
do_out:\n\
  %rc_o = call i64 @phase_write_stdout_bytes(ptr %ptr, {uty} %len)\n\
  ret void\n\
}}"
        );
        self.fn_defs.push(ir);
    }

    fn ensure_fmt_int_text(&mut self) {
        if !self.declared_externs.insert("__phase_fmt_int_text".to_string()) {
            return;
        }
        let uty = self.tctx.target.usize_ir_ty();
        let text = self.text_ty();
        let len_conv = if uty == "i64" {
            "  %out_len = add i64 %len64, 0".to_string()
        } else {
            format!("  %out_len = trunc i64 %len64 to {uty}")
        };
        let ir = format!(
            "define internal {text} @__phase_fmt_int_text(ptr %buf, i64 %val, i1 %is_signed, i32 %base, i1 %upper, i32 %min_width) #0 {{\n\
entry:\n\
  %lt0 = icmp slt i64 %val, 0\n\
  %is_neg = and i1 %is_signed, %lt0\n\
  %neg_val = sub i64 0, %val\n\
  %mag = select i1 %is_neg, i64 %neg_val, i64 %val\n\
  %w_neg = icmp slt i32 %min_width, 0\n\
  %w_pos = select i1 %w_neg, i32 0, i32 %min_width\n\
  %w_hi = icmp sgt i32 %w_pos, 64\n\
  %w_clamped = select i1 %w_hi, i32 64, i32 %w_pos\n\
  %base64 = zext i32 %base to i64\n\
  br label %dig_loop\n\
dig_loop:\n\
  %pos = phi i64 [ {INT_ROOM}, %entry ], [ %pos_next, %dig_loop ]\n\
  %cur = phi i64 [ %mag, %entry ], [ %quot, %dig_loop ]\n\
  %pos_next = sub i64 %pos, 1\n\
  %rem = urem i64 %cur, %base64\n\
  %quot = udiv i64 %cur, %base64\n\
  %rem8 = trunc i64 %rem to i8\n\
  %is_alpha = icmp uge i8 %rem8, 10\n\
  %alpha_off = select i1 %upper, i8 55, i8 87\n\
  %dig_num = add i8 %rem8, 48\n\
  %dig_hex = add i8 %rem8, %alpha_off\n\
  %ch = select i1 %is_alpha, i8 %dig_hex, i8 %dig_num\n\
  %slot = getelementptr inbounds i8, ptr %buf, i64 %pos_next\n\
  store i8 %ch, ptr %slot, align 1\n\
  %more = icmp ne i64 %quot, 0\n\
  br i1 %more, label %dig_loop, label %pad_setup\n\
pad_setup:\n\
  %sign_len = select i1 %is_neg, i64 1, i64 0\n\
  %w64 = zext i32 %w_clamped to i64\n\
  %w_gt_sign = icmp ugt i64 %w64, %sign_len\n\
  %w_sub_sign = sub i64 %w64, %sign_len\n\
  %target_digits = select i1 %w_gt_sign, i64 %w_sub_sign, i64 0\n\
  %init_digits = sub i64 {INT_ROOM}, %pos_next\n\
  br label %pad_check\n\
pad_check:\n\
  %ppos = phi i64 [ %pos_next, %pad_setup ], [ %ppos_next, %pad_body ]\n\
  %pdig = phi i64 [ %init_digits, %pad_setup ], [ %pdig_next, %pad_body ]\n\
  %need_pad = icmp ult i64 %pdig, %target_digits\n\
  br i1 %need_pad, label %pad_body, label %sign_check\n\
pad_body:\n\
  %ppos_next = sub i64 %ppos, 1\n\
  %pslot = getelementptr inbounds i8, ptr %buf, i64 %ppos_next\n\
  store i8 48, ptr %pslot, align 1\n\
  %pdig_next = add i64 %pdig, 1\n\
  br label %pad_check\n\
sign_check:\n\
  br i1 %is_neg, label %sign_emit, label %done\n\
sign_emit:\n\
  %spos = sub i64 %ppos, 1\n\
  %sslot = getelementptr inbounds i8, ptr %buf, i64 %spos\n\
  store i8 45, ptr %sslot, align 1\n\
  br label %done\n\
done:\n\
  %final_pos = phi i64 [ %ppos, %sign_check ], [ %spos, %sign_emit ]\n\
  %start_ptr = getelementptr inbounds i8, ptr %buf, i64 %final_pos\n\
  %len64 = sub i64 {INT_ROOM}, %final_pos\n\
{len_conv}\n\
  %r0 = insertvalue {text} poison, ptr %start_ptr, 0\n\
  %r1 = insertvalue {text} %r0, {uty} %out_len, 1\n\
  ret {text} %r1\n\
}}"
        );
        self.fn_defs.push(ir);
    }

    fn ensure_fmt_f64_text(&mut self) {
        if !self.declared_externs.insert("__phase_fmt_f64_text".to_string()) {
            return;
        }
        let uty = self.tctx.target.usize_ir_ty();
        let text = self.text_ty();
        self.declare_extern_raw("snprintf", format!("declare i32 @snprintf(ptr, {uty}, ptr, ...)"));
        let (fixed_sym, _) = self.intern_c_string("%.*f");
        let (def_sym, _) = self.intern_c_string("%.15g");
        let len_conv = if uty == "i64" {
            "  %out_len = zext i32 %clamped to i64".to_string()
        } else {
            "  %out_len = add i32 %clamped, 0".to_string()
        };
        let most = FLOAT_ROOM - 1;
        let ir = format!(
            "define internal {text} @__phase_fmt_f64_text(ptr %buf, double %val, i32 %prec) #0 {{\n\
entry:\n\
  %has_prec = icmp sge i32 %prec, 0\n\
  br i1 %has_prec, label %fmt_fixed, label %fmt_def\n\
fmt_fixed:\n\
  %n_fix = call i32 (ptr, {uty}, ptr, ...) @snprintf(ptr %buf, {uty} {FLOAT_ROOM}, ptr {fixed_sym}, i32 %prec, double %val)\n\
  br label %done_fmt\n\
fmt_def:\n\
  %n_def = call i32 (ptr, {uty}, ptr, ...) @snprintf(ptr %buf, {uty} {FLOAT_ROOM}, ptr {def_sym}, double %val)\n\
  br label %done_fmt\n\
done_fmt:\n\
  %n = phi i32 [ %n_fix, %fmt_fixed ], [ %n_def, %fmt_def ]\n\
  %too_big = icmp sgt i32 %n, {most}\n\
  %at_most = select i1 %too_big, i32 {most}, i32 %n\n\
  %failed = icmp slt i32 %at_most, 0\n\
  %clamped = select i1 %failed, i32 0, i32 %at_most\n\
{len_conv}\n\
  %r0 = insertvalue {text} poison, ptr %buf, 0\n\
  %r1 = insertvalue {text} %r0, {uty} %out_len, 1\n\
  ret {text} %r1\n\
}}"
        );
        self.fn_defs.push(ir);
    }

    fn ensure_fmt_bool_text(&mut self) {
        if !self.declared_externs.insert("__phase_fmt_bool_text".to_string()) {
            return;
        }
        let uty = self.tctx.target.usize_ir_ty();
        let text = self.text_ty();
        let (true_sym, _) = self.intern_c_string("true");
        let (false_sym, _) = self.intern_c_string("false");
        let ir = format!(
            "define internal {text} @__phase_fmt_bool_text(i1 %val) #0 {{\n\
entry:\n\
  %ptr = select i1 %val, ptr {true_sym}, ptr {false_sym}\n\
  %len = select i1 %val, {uty} 4, {uty} 5\n\
  %r0 = insertvalue {text} poison, ptr %ptr, 0\n\
  %r1 = insertvalue {text} %r0, {uty} %len, 1\n\
  ret {text} %r1\n\
}}"
        );
        self.fn_defs.push(ir);
    }
}

/// A line up to this long goes out in one write. A longer one takes a few, with the same bytes.
const LINE_ROOM: u64 = 4096;

/// A printed line, or the part of it that is known so far.
#[derive(Clone, Default)]
pub(super) struct Line {
    parts: Vec<LinePart>,
    to_stderr: bool,
}

#[derive(Clone)]
enum LinePart {
    /// Text that stands in the program.
    Fixed(String),
    Int { reg: String, signed: bool, base: u32, upper: bool, width: u32 },
    Float { reg: String, precision: i64 },
    Bool(String),
    Byte(String),
    /// Text in memory: where it starts and how long it is.
    Text { ptr: String, len: String },
}

impl Line {
    fn push_fixed(&mut self, more: &str) {
        match self.parts.last_mut() {
            _ if more.is_empty() => {}
            Some(LinePart::Fixed(text)) => text.push_str(more),
            _ => self.parts.push(LinePart::Fixed(more.to_string())),
        }
    }
}

/// One stretch of text: where it starts and how long it is.
struct Piece {
    ptr: String,
    len: String,
}

impl FnEmitter<'_> {
    /// `println` and its family: the whole line in one write. False when a value never finishes.
    ///
    /// The output is byte for byte what writing each part on its own gave. A value that calls
    /// something may print, wait or stop by itself, so what comes before it is written first. A plain
    /// value can only stop the program, and `emit_trap` then writes what is in `unsaid`.
    pub(super) fn emit_say_line(
        &mut self,
        args: &[Arg],
        to_stderr: bool,
        line_end: bool,
    ) -> Result<bool, CodegenError> {
        let mut line = Line { parts: Vec::new(), to_stderr };
        match args.first().map(|a| &a.value.kind) {
            Some(ExprKind::Literal(Literal::Str(template))) => {
                let mut values = args[1..].iter();
                for part in parse_template(template).unwrap_or_default() {
                    match part {
                        TemplatePart::Literal(lit) => line.push_fixed(&lit),
                        TemplatePart::Slot(spec) => {
                            let Some(arg) = values.next() else { continue };
                            if !self.is_plain_value(&arg.value) {
                                self.say(&line);
                                line.parts.clear();
                            }
                            if !line.parts.is_empty() {
                                self.mod_emit.unsaid = Some(line.clone());
                            }
                            let v = self.emit_expr(&arg.value, None);
                            self.mod_emit.unsaid = None;
                            let Some(v) = v? else { return Ok(false) };
                            line.parts.extend(self.line_part(v, &spec.kind));
                        }
                    }
                }
            }
            Some(_) => {
                let Some(v) = self.emit_expr(&args[0].value, None)? else { return Ok(false) };
                line.parts.extend(self.line_part(v, &FormatKind::Default));
            }
            None => {}
        }
        if line_end {
            line.push_fixed("\n");
        }
        self.say(&line);
        Ok(true)
    }

    /// Reads variables and does sums with numbers, and nothing else: it calls nothing, prints
    /// nothing, changes nothing and gives nothing back to the system.
    fn is_plain_value(&self, e: &Expr) -> bool {
        let ty = |e: &Expr| self.hir.node_types.get(&e.id);
        let is_number = |e: &Expr| {
            matches!(
                ty(e),
                Some(HirType::Int(_) | HirType::UInt(_) | HirType::Float(_) | HirType::Bool | HirType::Char)
            )
        };
        match &e.kind {
            ExprKind::Path(_) | ExprKind::Literal(_) => true,
            ExprKind::FieldAccess { target, .. } => self.is_plain_value(target),
            ExprKind::Unary { expr, .. } | ExprKind::Cast { expr, .. } => {
                is_number(e) && self.is_plain_value(expr)
            }
            ExprKind::Binary { lhs, rhs, .. } => {
                is_number(lhs) && is_number(rhs) && self.is_plain_value(lhs) && self.is_plain_value(rhs)
            }
            ExprKind::Index { target, indices } => {
                let mut of = ty(target);
                while let Some(HirType::Ref { inner, .. } | HirType::MutRef { inner, .. }) = of {
                    of = Some(inner);
                }
                is_number(e)
                    && matches!(of, Some(HirType::Array { .. } | HirType::Slice { .. } | HirType::Tensor { .. }))
                    && self.is_plain_value(target)
                    && indices.iter().all(|i| is_number(i) && self.is_plain_value(i))
            }
            _ => false,
        }
    }

    /// How a value looks in a line. `None` for a value that prints as nothing.
    fn line_part(&mut self, v: IrVal, kind: &FormatKind) -> Option<LinePart> {
        if let FormatKind::FloatFixed { precision } = kind {
            let wide = self.coerce(v, &ValType::Float(64));
            return Some(LinePart::Float { reg: wide.reg, precision: *precision as i64 });
        }
        let is_bytes = |t: &ValType| match t {
            ValType::Slice { elem, .. } | ValType::Tensor { elem, .. } => matches!(**elem, ValType::UInt(8)),
            _ => false,
        };
        match (kind, &v.ty) {
            (FormatKind::Int { .. }, _) | (_, ValType::Int(_) | ValType::UInt(_)) => {
                let signed = !matches!(v.ty, ValType::UInt(_));
                let reg = match v.ty {
                    ValType::Int(bits) | ValType::UInt(bits) if bits < 64 => {
                        let r = self.next_reg("say_wide");
                        let ext = if signed { "sext" } else { "zext" };
                        self.emit_line(format!("{r} = {ext} i{bits} {} to i64", v.reg));
                        r
                    }
                    _ => v.reg,
                };
                let (base, upper, width) = match kind {
                    FormatKind::Int { base, upper, zero_pad_width } => (*base, *upper, *zero_pad_width),
                    _ => (10, false, 0),
                };
                Some(LinePart::Int { reg, signed, base: base as u32, upper, width: width as u32 })
            }
            (_, ValType::Float(_)) => {
                let wide = self.coerce(v, &ValType::Float(64));
                Some(LinePart::Float { reg: wide.reg, precision: -1 })
            }
            (_, ValType::Bool) => Some(LinePart::Bool(v.reg)),
            (_, ValType::Char) => {
                let byte = self.next_reg("say_byte");
                self.emit_line(format!("{byte} = trunc i32 {} to i8", v.reg));
                Some(LinePart::Byte(byte))
            }
            (_, ValType::Ref { inner, .. }) if is_bytes(inner) => {
                let ir = self.mod_emit.tctx.ir_mem_ty(inner);
                let r = self.next_reg("say_ref");
                self.emit_line(format!("{r} = load {ir}, ptr {}", v.reg));
                Some(self.text_part(&ir, &r, "fmt_r"))
            }
            (_, t) if is_bytes(t) || matches!(t, ValType::Str | ValType::Slice { .. }) => {
                let ir = self.mod_emit.tctx.ir_ty(&v.ty);
                let name = if matches!(t, ValType::Tensor { .. }) { "fmt_t" } else { "fmt_s" };
                Some(self.text_part(&ir, &v.reg, name))
            }
            _ => None,
        }
    }

    fn text_part(&mut self, ir: &str, reg: &str, name: &str) -> LinePart {
        let ptr = self.next_reg(&format!("{name}p"));
        let len = self.next_reg(&format!("{name}l"));
        self.emit_line(format!("{ptr} = extractvalue {ir} {reg}, 0"));
        self.emit_line(format!("{len} = extractvalue {ir} {reg}, 1"));
        LinePart::Text { ptr, len }
    }

    /// Writes a line, or the start of one, in one go.
    pub(super) fn say(&mut self, line: &Line) {
        let uty = self.usize_ir();
        let to_stderr = line.to_stderr as u8;
        // One stretch of text needs no putting together.
        let alone = match line.parts.as_slice() {
            [] => return,
            [LinePart::Fixed(text)] => {
                let (ptr, len) = self.mod_emit.intern_c_string(text);
                Some((ptr.to_string(), len.to_string()))
            }
            [LinePart::Text { ptr, len }] => Some((ptr.clone(), len.clone())),
            _ => None,
        };
        if let Some((ptr, len)) = alone {
            let name = if line.to_stderr { "stderr" } else { "stdout" };
            let rc = self.next_reg("say");
            self.emit_line(format!("{rc} = call i64 @phase_write_{name}_bytes(ptr {ptr}, {uty} {len})"));
            return;
        }
        let text = self.mod_emit.text_ty();
        let (mut params, mut given) = (Vec::new(), Vec::new());
        let n = line.parts.len();
        // The room for digits is in the writer, not here, so a function that prints a lot and calls
        // itself doesn't need more stack.
        let mut body = format!("  %views = alloca [{n} x {text}], align 8\n");
        let mut take = |ir: &str, reg: &str| -> String {
            let name = format!("%v{}", params.len());
            params.push(format!("{ir} {name}"));
            given.push(format!("{ir} {reg}"));
            name
        };
        for (i, part) in line.parts.iter().enumerate() {
            let view = match part {
                LinePart::Fixed(lit) => {
                    let (ptr, len) = self.mod_emit.intern_c_string(lit);
                    format!("{{ ptr {ptr}, {uty} {len} }}")
                }
                LinePart::Int { reg, signed, base, upper, width } => {
                    self.mod_emit.ensure_fmt_int_text();
                    let v = take("i64", reg);
                    body += &format!(
                        "  %room{i} = alloca [{INT_ROOM} x i8], align 1\n  %text{i} = call {text} @__phase_fmt_int_text(ptr %room{i}, i64 {v}, i1 {}, i32 {base}, i1 {}, i32 {width})\n",
                        *signed as u8, *upper as u8
                    );
                    format!("%text{i}")
                }
                LinePart::Float { reg, precision } => {
                    self.mod_emit.ensure_fmt_f64_text();
                    let v = take("double", reg);
                    body += &format!(
                        "  %room{i} = alloca [{FLOAT_ROOM} x i8], align 1\n  %text{i} = call {text} @__phase_fmt_f64_text(ptr %room{i}, double {v}, i32 {precision})\n"
                    );
                    format!("%text{i}")
                }
                LinePart::Bool(reg) => {
                    self.mod_emit.ensure_fmt_bool_text();
                    let v = take("i1", reg);
                    body += &format!("  %text{i} = call {text} @__phase_fmt_bool_text(i1 {v})\n");
                    format!("%text{i}")
                }
                LinePart::Byte(reg) => {
                    let v = take("i8", reg);
                    body += &format!(
                        "  %room{i} = alloca i8, align 1\n  store i8 {v}, ptr %room{i}, align 1\n"
                    );
                    format!("{{ ptr %room{i}, {uty} 1 }}")
                }
                LinePart::Text { ptr, len } => {
                    let (p, l) = (take("ptr", ptr), take(uty, len));
                    format!("{{ ptr {p}, {uty} {l} }}")
                }
            };
            // A pair of values that aren't constants has to be made step by step.
            let view = if view.starts_with("{ ptr %") {
                let inside = view.trim_start_matches("{ ").trim_end_matches(" }");
                let (ptr, len) = inside.split_once(", ").expect("a pointer and a length");
                body += &format!(
                    "  %half{i} = insertvalue {text} poison, {ptr}, 0\n  %text{i} = insertvalue {text} %half{i}, {len}, 1\n"
                );
                format!("%text{i}")
            } else {
                view
            };
            body += &format!(
                "  %at{i} = getelementptr inbounds {text}, ptr %views, {uty} {i}\n  store {text} {view}, ptr %at{i}, align 8\n"
            );
        }
        self.mod_emit.ensure_say_views();
        body += &format!("  call void @__phase_say_views(ptr %views, {uty} {n}, i1 {to_stderr})\n  ret void\n");
        let shape = format!("({}) #0 {{\nentry:\n{body}}}", params.join(", "));
        let next = format!("__phase_say_{}", self.mod_emit.say_fns.len());
        let name = match self.mod_emit.say_fns.get(&shape) {
            Some(name) => name.clone(),
            None => {
                self.mod_emit.fn_defs.push(format!("define internal void @{next}{shape}"));
                self.mod_emit.say_fns.insert(shape, next.clone());
                next
            }
        };
        self.emit_line(format!("call void @{name}({})", given.join(", ")));
    }

    /// `format("{a} and {b}")`: the text `println` would print, given back as a new `tensor<u8>`.
    /// `None` when a value inside the braces never finishes.
    pub(super) fn emit_format(
        &mut self,
        call_id: NodeId,
        args: &[Arg],
        line: u32,
    ) -> Result<Option<IrVal>, CodegenError> {
        let mut pieces = Vec::new();
        match args.first().map(|a| &a.value.kind) {
            Some(ExprKind::Literal(Literal::Str(template))) => {
                let parts = parse_template(template).map_err(CodegenError::Unsupported)?;
                let mut values = args[1..].iter();
                for part in parts {
                    match part {
                        TemplatePart::Literal(lit) if lit.is_empty() => {}
                        TemplatePart::Literal(lit) => {
                            let (ptr, len) = self.mod_emit.intern_c_string(&lit);
                            pieces.push(Piece { ptr, len: len.to_string() });
                        }
                        TemplatePart::Slot(spec) => {
                            let Some(arg) = values.next() else { continue };
                            // A call may change or free what an earlier piece still points at, so
                            // that text is copied out first, in the order it's written.
                            if !pieces.is_empty() && !arg.value.only_reads() {
                                let so_far = self.join_pieces(call_id, &pieces, line)?;
                                self.register_temp_aff(arg.id, &so_far);
                                let ir = self.mod_emit.tctx.ir_ty(&so_far.ty);
                                pieces = vec![self.take_view(&ir, &so_far.reg)];
                            }
                            let Some(v) = self.emit_expr(&arg.value, None)? else {
                                return Ok(None);
                            };
                            pieces.push(self.text_of(v, &spec.kind)?);
                        }
                    }
                }
            }
            Some(_) => {
                let Some(v) = self.emit_expr(&args[0].value, None)? else {
                    return Ok(None);
                };
                pieces.push(self.text_of(v, &FormatKind::Default)?);
            }
            None => {}
        }
        self.join_pieces(call_id, &pieces, line).map(Some)
    }

    /// The text of one value, as a view that lives at least until the next statement.
    fn text_of(&mut self, v: IrVal, kind: &FormatKind) -> Result<Piece, CodegenError> {
        let text = self.mod_emit.text_ty();
        let view = match (kind, &v.ty) {
            (_, ValType::Int(bits) | ValType::UInt(bits)) => {
                let signed = matches!(v.ty, ValType::Int(_));
                let wide = if *bits < 64 {
                    let r = self.next_reg("txt_wide");
                    let ext = if signed { "sext" } else { "zext" };
                    self.emit_line(format!("{r} = {ext} i{bits} {} to i64", v.reg));
                    r
                } else {
                    v.reg.clone()
                };
                let (base, upper, width) = match kind {
                    FormatKind::Int { base, upper, zero_pad_width } => (*base, *upper, *zero_pad_width),
                    _ => (10, false, 0),
                };
                self.mod_emit.ensure_fmt_int_text();
                let buf = self.text_room(INT_ROOM);
                let r = self.next_reg("txt_int");
                self.emit_line(format!(
                    "{r} = call {text} @__phase_fmt_int_text(ptr {buf}, i64 {wide}, i1 {}, i32 {base}, i1 {}, i32 {width})",
                    signed as u8, upper as u8
                ));
                r
            }
            (_, ValType::Float(_)) => {
                let precision = match kind {
                    FormatKind::FloatFixed { precision } => *precision as i64,
                    _ => -1,
                };
                let wide = self.coerce(v, &ValType::Float(64));
                self.mod_emit.ensure_fmt_f64_text();
                let buf = self.text_room(FLOAT_ROOM);
                let r = self.next_reg("txt_float");
                self.emit_line(format!(
                    "{r} = call {text} @__phase_fmt_f64_text(ptr {buf}, double {}, i32 {precision})",
                    wide.reg
                ));
                r
            }
            (_, ValType::Bool) => {
                self.mod_emit.ensure_fmt_bool_text();
                let r = self.next_reg("txt_bool");
                self.emit_line(format!("{r} = call {text} @__phase_fmt_bool_text(i1 {})", v.reg));
                r
            }
            (_, ValType::Char) => {
                let byte = self.next_reg("txt_byte");
                let buf = self.text_room(1);
                self.emit_line(format!("{byte} = trunc i32 {} to i8", v.reg));
                self.emit_line(format!("store i8 {byte}, ptr {buf}, align 1"));
                return Ok(Piece { ptr: buf, len: "1".into() });
            }
            (_, ValType::Ref { inner, .. }) => {
                let ir = self.mod_emit.tctx.ir_mem_ty(inner);
                let r = self.next_reg("txt_ref");
                self.emit_line(format!("{r} = load {ir}, ptr {}", v.reg));
                let inner = (**inner).clone();
                return self.text_of(IrVal { reg: r, ty: inner }, kind);
            }
            // `str`, a byte slice and a byte tensor all begin with the pointer and the length.
            (_, ValType::Str | ValType::Slice { .. } | ValType::Tensor { .. }) => {
                let ir = self.mod_emit.tctx.ir_ty(&v.ty);
                return Ok(self.take_view(&ir, &v.reg));
            }
            (_, other) => {
                return Err(CodegenError::Unsupported(format!("text of a value of type {other:?}")));
            }
        };
        Ok(self.take_view(&text, &view))
    }

    fn take_view(&mut self, ir: &str, reg: &str) -> Piece {
        let ptr = self.next_reg("txt_p");
        let len = self.next_reg("txt_l");
        self.emit_line(format!("{ptr} = extractvalue {ir} {reg}, 0"));
        self.emit_line(format!("{len} = extractvalue {ir} {reg}, 1"));
        Piece { ptr, len }
    }

    fn text_room(&mut self, bytes: u64) -> String {
        self.alloc_stack(&ValType::Array { elem: Box::new(ValType::UInt(8)), len: bytes }, "txt")
    }

    /// One new `tensor<u8>` holding every piece in order.
    fn join_pieces(&mut self, call_id: NodeId, pieces: &[Piece], line: u32) -> Result<IrVal, CodegenError> {
        let uty = self.usize_ir();
        let mut starts = Vec::with_capacity(pieces.len());
        let mut total = "0".to_string();
        for p in pieces {
            let start = total.clone();
            total = self.emit_checked_uadd_usize(&total, &p.len, "text too long", line);
            starts.push(start);
        }
        let region = match self.hir.node_types.get(&call_id) {
            Some(HirType::Tensor { region: Some(0), .. }) => None,
            _ => self.active_region_ptr(None),
        };
        let (data, owned) = match region {
            Some(r) => (self.emit_region_alloc_checked("txt_new", &r, &total, "64", "out of memory", line), 0),
            None => {
                let p = self.next_reg("txt_new");
                self.emit_line(format!("{p} = call noalias ptr @calloc({uty} {total}, {uty} 1)"));
                let missing = self.next_reg("txt_missing");
                let empty = self.next_reg("txt_wanted");
                let failed = self.next_reg("txt_failed");
                self.emit_line(format!("{missing} = icmp eq ptr {p}, null"));
                self.emit_line(format!("{empty} = icmp ne {uty} {total}, 0"));
                self.emit_line(format!("{failed} = and i1 {missing}, {empty}"));
                let ok_bb = self.next_bb("txt_ok");
                let fail_bb = self.next_bb("txt_oom");
                self.emit_line(format!("br i1 {failed}, label %{fail_bb}, label %{ok_bb}"));
                self.start_bb(&fail_bb);
                self.emit_trap("out of memory", line);
                self.start_bb(&ok_bb);
                (p, 1)
            }
        };
        let memcpy = self.mod_emit.memcpy_intrinsic();
        for (p, start) in pieces.iter().zip(&starts) {
            let to = self.next_reg("txt_to");
            self.emit_line(format!("{to} = getelementptr inbounds i8, ptr {data}, {uty} {start}"));
            self.emit_line(format!("call void @{memcpy}(ptr {to}, ptr {}, {uty} {}, i1 false)", p.ptr, p.len));
        }
        let ty = ValType::Tensor { elem: Box::new(ValType::UInt(8)), rank: 1 };
        let ir = self.mod_emit.tctx.ir_ty(&ty);
        let dims = self.next_reg("txt_dims");
        self.emit_line(format!("{dims} = insertvalue [1 x {uty}] poison, {uty} {total}, 0"));
        let fields =
            [format!("ptr {data}"), format!("{uty} {total}"), format!("[1 x {uty}] {dims}"), format!("i1 {owned}")];
        let mut whole = "poison".to_string();
        for (i, field) in fields.iter().enumerate() {
            let next = self.next_reg("txt_val");
            self.emit_line(format!("{next} = insertvalue {ir} {whole}, {field}, {i}"));
            whole = next;
        }
        Ok(IrVal { reg: whole, ty })
    }
}
