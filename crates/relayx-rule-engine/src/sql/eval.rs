//! EMQX SQL AST evaluator and SQL `LIKE` pattern matcher.

use super::builtins::eval_builtin;
use super::{BinaryOp, CompiledSql, Expr, SelectItem, SqlKind, UnaryOp};
use relayx_proto::topic_matches;
use serde_json::{Map, Number, Value};
use std::cmp::Ordering;

/// Variable bindings and metadata available while evaluating an EMQX SQL statement.
#[derive(Debug, Clone)]
pub struct EvalContext {
    /// Logical MQTT topic (for `topic()` built-in and `topic` field).
    pub topic: String,
    /// Top-level event fields (`topic`, `clientid`, `username`, `qos`, `retain`, `timestamp`, `payload`, etc.).
    pub fields: Map<String, Value>,
    /// Local scoped variables (e.g. FOREACH `item` or custom alias).
    pub locals: Map<String, Value>,
    /// Current FOREACH object fallback when accessing unqualified fields inside DO/INCASE.
    pub foreach_item: Option<Value>,
}

impl EvalContext {
    /// Create a new [`EvalContext`] for `topic` and top-level event `fields`.
    pub fn new(topic: String, fields: Map<String, Value>) -> Self {
        Self {
            topic,
            fields,
            locals: Map::new(),
            foreach_item: None,
        }
    }

    /// Resolve an identifier against locals, top-level fields, and the active `FOREACH` item.
    pub fn lookup(&self, name: &str) -> Value {
        if let Some(v) = self.locals.get(name) {
            return v.clone();
        }
        if let Some(v) = self.fields.get(name) {
            return v.clone();
        }
        if let Some(Value::Object(obj)) = &self.foreach_item {
            if let Some(v) = obj.get(name) {
                return v.clone();
            }
        }
        Value::Null
    }
}

const MAX_FOREACH_RESULTS: usize = 10_000;

/// Evaluate a compiled SQL statement against an [`EvalContext`].
/// Returns `Vec<Value>`:
/// - Empty vec if the `WHERE` predicate fails (or `FOREACH` produces 0 passing items).
/// - 1 item for a passing `SELECT` statement.
/// - `0..N` items (capped at `10_000`) for a passing `FOREACH` or nested `FOREACH` statement.
pub fn evaluate_sql(sql: &CompiledSql, ctx: &EvalContext) -> Vec<Value> {
    if let Some(where_expr) = &sql.where_expr {
        if !is_truthy(&eval_expr(where_expr, ctx)) {
            return Vec::new();
        }
    }
    let mut results = Vec::new();
    eval_sql_kind(&sql.kind, ctx, &mut results);
    results
}

fn eval_sql_kind(kind: &SqlKind, ctx: &EvalContext, results: &mut Vec<Value>) {
    if results.len() >= MAX_FOREACH_RESULTS {
        return;
    }
    match kind {
        SqlKind::Select { items } => results.push(eval_select_items(items, ctx)),
        SqlKind::Foreach {
            target,
            alias,
            do_items,
            incase,
        } => eval_foreach_leaf(
            target,
            alias.as_deref(),
            do_items,
            incase.as_ref(),
            ctx,
            results,
        ),
        SqlKind::NestedForeach {
            target,
            alias,
            incase,
            inner,
        } => {
            for elem in expand_foreach_elements(eval_expr(target, ctx)) {
                if results.len() >= MAX_FOREACH_RESULTS {
                    break;
                }
                let iter_ctx = bind_foreach_ctx(ctx, alias.as_deref(), &elem);
                if let Some(cond) = incase {
                    if !is_truthy(&eval_expr(cond, &iter_ctx)) {
                        continue;
                    }
                }
                eval_sql_kind(inner, &iter_ctx, results);
            }
        }
    }
}

fn eval_foreach_leaf(
    target: &Expr,
    alias: Option<&str>,
    do_items: &[SelectItem],
    incase: Option<&Expr>,
    ctx: &EvalContext,
    results: &mut Vec<Value>,
) {
    for elem in expand_foreach_elements(eval_expr(target, ctx)) {
        if results.len() >= MAX_FOREACH_RESULTS {
            break;
        }
        let iter_ctx = bind_foreach_ctx(ctx, alias, &elem);
        if let Some(cond) = incase {
            if !is_truthy(&eval_expr(cond, &iter_ctx)) {
                continue;
            }
        }
        if do_items.is_empty() {
            results.push(wrap_foreach_element(elem, alias));
        } else {
            results.push(eval_select_items(do_items, &iter_ctx));
        }
    }
}

fn expand_foreach_elements(target_val: Value) -> Vec<Value> {
    match target_val {
        Value::Array(arr) => arr,
        Value::Object(map) => map
            .into_iter()
            .map(|(k, v)| {
                let mut entry = Map::new();
                entry.insert("key".into(), Value::String(k));
                entry.insert("value".into(), v);
                Value::Object(entry)
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn bind_foreach_ctx(ctx: &EvalContext, alias: Option<&str>, elem: &Value) -> EvalContext {
    let mut iter_ctx = ctx.clone();
    iter_ctx.locals.insert("item".into(), elem.clone());
    if let Some(a) = alias {
        iter_ctx.locals.insert(a.to_string(), elem.clone());
    }
    iter_ctx.foreach_item = Some(elem.clone());
    iter_ctx
}

fn wrap_foreach_element(elem: Value, alias: Option<&str>) -> Value {
    match elem {
        Value::Object(m) => Value::Object(m),
        other => {
            let mut m = Map::new();
            m.insert(alias.unwrap_or("item").to_string(), other);
            Value::Object(m)
        }
    }
}

fn eval_select_items(items: &[SelectItem], ctx: &EvalContext) -> Value {
    let mut out = Map::new();
    for item in items {
        match item {
            SelectItem::Wildcard => {
                for (k, v) in &ctx.fields {
                    out.insert(k.clone(), v.clone());
                }
                if let Some(Value::Object(obj)) = &ctx.foreach_item {
                    for (k, v) in obj {
                        out.insert(k.clone(), v.clone());
                    }
                }
            }
            SelectItem::Expr { expr, alias } => {
                let val = eval_expr(expr, ctx);
                let key = alias.clone().unwrap_or_else(|| default_column_name(expr));
                out.insert(key, val);
            }
        }
    }
    Value::Object(out)
}

fn default_column_name(expr: &Expr) -> String {
    match expr {
        Expr::Ident(s) => s.clone(),
        Expr::FieldAccess { field, .. } => field.clone(),
        Expr::FunctionCall { name, .. } => name.clone(),
        Expr::IndexAccess { base, .. } => default_column_name(base),
        _ => "expr".to_string(),
    }
}

/// Evaluate a single SQL [`Expr`] against `ctx`, returning a JSON [`Value`].
pub fn eval_expr(expr: &Expr, ctx: &EvalContext) -> Value {
    match expr {
        Expr::Literal(v) => v.clone(),
        Expr::Ident(name) => ctx.lookup(name),
        Expr::FieldAccess { base, field } => eval_field_access(base, field, ctx),
        Expr::IndexAccess { base, index } => eval_index_access(base, index, ctx),
        Expr::Unary { op, expr } => eval_unary(op, expr, ctx),
        Expr::Binary { left, op, right } => eval_binary(left, op, right, ctx),
        Expr::IsNull { expr, negated } => {
            let is_null = eval_expr(expr, ctx).is_null();
            Value::Bool(if *negated { !is_null } else { is_null })
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => eval_in_list(expr, list, *negated, ctx),
        Expr::Like {
            expr,
            pattern,
            negated,
        } => {
            let l = eval_expr(expr, ctx);
            let p = eval_expr(pattern, ctx);
            let matched = match (l.as_str(), p.as_str()) {
                (Some(s), Some(pat)) => sql_like_match(s, pat),
                _ => false,
            };
            Value::Bool(if *negated { !matched } else { matched })
        }
        Expr::Case {
            operand,
            when_clauses,
            else_expr,
        } => eval_case(operand.as_deref(), when_clauses, else_expr.as_deref(), ctx),
        Expr::FunctionCall { name, args } => {
            let eval_args: Vec<Value> = args.iter().map(|a| eval_expr(a, ctx)).collect();
            eval_builtin(name, &eval_args, ctx)
        }
    }
}

fn eval_field_access(base: &Expr, field: &str, ctx: &EvalContext) -> Value {
    match eval_expr(base, ctx) {
        Value::Object(map) => map.get(field).cloned().unwrap_or(Value::Null),
        Value::Array(arr) => field
            .parse::<usize>()
            .ok()
            .and_then(|idx| arr.get(idx).cloned())
            .unwrap_or(Value::Null),
        _ => Value::Null,
    }
}

fn eval_index_access(base: &Expr, index: &Expr, ctx: &EvalContext) -> Value {
    match (eval_expr(base, ctx), eval_expr(index, ctx)) {
        (Value::Array(arr), Value::Number(n)) => n
            .as_i64()
            .and_then(|i| {
                if i < 0 {
                    arr.len().checked_sub(i.unsigned_abs() as usize)
                } else {
                    Some(i as usize)
                }
            })
            .and_then(|u| arr.get(u).cloned())
            .unwrap_or(Value::Null),
        (Value::Object(map), Value::String(k)) => map.get(&k).cloned().unwrap_or(Value::Null),
        (Value::Object(map), Value::Number(n)) => {
            map.get(&n.to_string()).cloned().unwrap_or(Value::Null)
        }
        _ => Value::Null,
    }
}

fn eval_unary(op: &UnaryOp, expr: &Expr, ctx: &EvalContext) -> Value {
    let val = eval_expr(expr, ctx);
    match op {
        UnaryOp::Not => Value::Bool(!is_truthy(&val)),
        UnaryOp::Pos => match val {
            Value::Number(n) => Value::Number(n),
            _ => Value::Null,
        },
        UnaryOp::Neg => match val {
            Value::Number(n) => n
                .as_i128()
                .and_then(|i| Number::from_i128(-i))
                .or_else(|| Number::from_f64(-n.as_f64()?))
                .map(Value::Number)
                .unwrap_or(Value::Null),
            _ => Value::Null,
        },
    }
}

fn eval_binary(left: &Expr, op: &BinaryOp, right: &Expr, ctx: &EvalContext) -> Value {
    match op {
        BinaryOp::And => {
            Value::Bool(is_truthy(&eval_expr(left, ctx)) && is_truthy(&eval_expr(right, ctx)))
        }
        BinaryOp::Or => {
            Value::Bool(is_truthy(&eval_expr(left, ctx)) || is_truthy(&eval_expr(right, ctx)))
        }
        BinaryOp::Eq => Value::Bool(values_equal(&eval_expr(left, ctx), &eval_expr(right, ctx))),
        BinaryOp::Ne => Value::Bool(!values_equal(&eval_expr(left, ctx), &eval_expr(right, ctx))),
        BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => Value::Bool(compare_ordered(
            &eval_expr(left, ctx),
            op,
            &eval_expr(right, ctx),
        )),
        BinaryOp::TopicMatch => match (
            eval_expr(left, ctx).as_str(),
            eval_expr(right, ctx).as_str(),
        ) {
            (Some(topic), Some(filter)) => Value::Bool(topic_matches(topic, filter)),
            _ => Value::Bool(false),
        },
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
            eval_arithmetic(&eval_expr(left, ctx), op, &eval_expr(right, ctx))
        }
    }
}

fn eval_in_list(expr: &Expr, list: &[Expr], negated: bool, ctx: &EvalContext) -> Value {
    let val = eval_expr(expr, ctx);
    let found = if list.len() == 1 {
        let item = eval_expr(&list[0], ctx);
        match item {
            Value::Array(arr) => arr.iter().any(|el| values_equal(&val, el)),
            other => values_equal(&val, &other),
        }
    } else {
        list.iter()
            .any(|candidate| values_equal(&val, &eval_expr(candidate, ctx)))
    };
    Value::Bool(if negated { !found } else { found })
}

fn eval_case(
    operand: Option<&Expr>,
    when_clauses: &[(Expr, Expr)],
    else_expr: Option<&Expr>,
    ctx: &EvalContext,
) -> Value {
    if let Some(op_expr) = operand {
        let target = eval_expr(op_expr, ctx);
        for (when_e, then_e) in when_clauses {
            if values_equal(&target, &eval_expr(when_e, ctx)) {
                return eval_expr(then_e, ctx);
            }
        }
    } else {
        for (cond_e, then_e) in when_clauses {
            if is_truthy(&eval_expr(cond_e, ctx)) {
                return eval_expr(then_e, ctx);
            }
        }
    }
    else_expr.map(|e| eval_expr(e, ctx)).unwrap_or(Value::Null)
}

pub(super) fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map(|f| f != 0.0).unwrap_or(false),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

pub(super) fn values_equal(a: &Value, b: &Value) -> bool {
    if let (Value::Number(a), Value::Number(b)) = (a, b) {
        if a.is_f64() && b.is_f64() {
            return (a.as_f64().unwrap() - b.as_f64().unwrap()).abs() < 1e-12;
        }
        return compare_numbers(a, b) == Some(Ordering::Equal);
    }
    a == b
}

fn compare_numbers(a: &Number, b: &Number) -> Option<Ordering> {
    // i128 represents both signed and unsigned JSON integers exactly.
    match (a.as_i128(), b.as_i128()) {
        (Some(i), Some(j)) => Some(i.cmp(&j)),
        (Some(i), None) => compare_integer_float(i, b.as_f64()?),
        (None, Some(j)) => compare_integer_float(j, a.as_f64()?).map(Ordering::reverse),
        (None, None) => a.as_f64()?.partial_cmp(&b.as_f64()?),
    }
}

fn compare_integer_float(i: i128, f: f64) -> Option<Ordering> {
    if f.is_nan() {
        return None;
    }
    // Both endpoints of the half-open i128 range are exact powers of two.
    if f < i128::MIN as f64 {
        return Some(Ordering::Greater);
    }
    if f >= -(i128::MIN as f64) {
        return Some(Ordering::Less);
    }
    match i.cmp(&(f.trunc() as i128)) {
        Ordering::Equal => 0.0_f64.partial_cmp(&f.fract()),
        order => Some(order),
    }
}

#[test]
fn integer_float_nonfinite_and_range_edges() {
    assert_eq!(compare_integer_float(0, f64::NAN), None);
    for f in [f64::MAX, f64::INFINITY] {
        assert_eq!(compare_integer_float(i128::MAX, f), Some(Ordering::Less));
        assert_eq!(
            compare_integer_float(i128::MIN, -f),
            Some(Ordering::Greater)
        );
    }
    assert_eq!(compare_integer_float(0, -0.0), Some(Ordering::Equal));
}

fn compare_ordered(lhs: &Value, op: &BinaryOp, rhs: &Value) -> bool {
    let order = match (lhs, rhs) {
        (Value::Number(a), Value::Number(b)) => compare_numbers(a, b),
        (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
        _ => return false,
    };
    match op {
        BinaryOp::Lt => order == Some(Ordering::Less),
        BinaryOp::Le => order.is_some_and(Ordering::is_le),
        BinaryOp::Gt => order == Some(Ordering::Greater),
        BinaryOp::Ge => order.is_some_and(Ordering::is_ge),
        _ => false,
    }
}

fn eval_arithmetic(lhs: &Value, op: &BinaryOp, rhs: &Value) -> Value {
    if let (Some(a), Some(b)) = (lhs.as_i64(), rhs.as_i64()) {
        if let Some(int_res) = eval_int_arithmetic(a, op, b) {
            return int_res;
        }
    }
    let (Some(a), Some(b)) = (lhs.as_f64(), rhs.as_f64()) else {
        return Value::Null;
    };
    let result = match op {
        BinaryOp::Add => a + b,
        BinaryOp::Sub => a - b,
        BinaryOp::Mul => a * b,
        BinaryOp::Div if b != 0.0 => a / b,
        BinaryOp::Mod if b != 0.0 => a % b,
        _ => return Value::Null,
    };
    Number::from_f64(result)
        .map(Value::Number)
        .unwrap_or(Value::Null)
}

fn eval_int_arithmetic(a: i64, op: &BinaryOp, b: i64) -> Option<Value> {
    match op {
        BinaryOp::Add => a.checked_add(b).map(|r| Value::Number(r.into())),
        BinaryOp::Sub => a.checked_sub(b).map(|r| Value::Number(r.into())),
        BinaryOp::Mul => a.checked_mul(b).map(|r| Value::Number(r.into())),
        BinaryOp::Div => {
            if b == 0 {
                return Some(Value::Null);
            }
            if a.checked_rem(b) == Some(0) {
                return a.checked_div(b).map(|r| Value::Number(r.into()));
            }
            None
        }
        BinaryOp::Mod => {
            if b == 0 {
                return Some(Value::Null);
            }
            Some(
                a.checked_rem(b)
                    .map(|r| Value::Number(r.into()))
                    .unwrap_or(Value::Null),
            )
        }
        _ => None,
    }
}

/// Non-backtracking DP implementation of SQL `LIKE` supporting `%` (0+ chars), `_` (1 char), and `\`.
pub fn sql_like_match(text: &str, pattern: &str) -> bool {
    #[derive(Clone, Copy)]
    enum Pat {
        AnySeq,
        AnyOne,
        Literal(char),
    }

    let mut pat_elems = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => pat_elems.push(Pat::Literal(chars.next().unwrap_or('\\'))),
            '%' => {
                if !matches!(pat_elems.last(), Some(Pat::AnySeq)) {
                    pat_elems.push(Pat::AnySeq);
                }
            }
            '_' => pat_elems.push(Pat::AnyOne),
            lit => pat_elems.push(Pat::Literal(lit)),
        }
    }

    let t: Vec<char> = text.chars().collect();
    let n = t.len();
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;

    for p in &pat_elems {
        curr.fill(false);
        match *p {
            Pat::AnySeq => {
                let mut seen_true = false;
                for j in 0..=n {
                    if prev[j] {
                        seen_true = true;
                    }
                    curr[j] = seen_true;
                }
            }
            Pat::AnyOne => curr[1..=n].copy_from_slice(&prev[..n]),
            Pat::Literal(ch) => {
                for j in 1..=n {
                    curr[j] = prev[j - 1] && t[j - 1] == ch;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}
