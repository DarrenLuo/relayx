//! EMQX SQL AST evaluator and SQL `LIKE` pattern matcher.

use super::builtins::eval_builtin;
use super::{BinaryOp, CompiledSql, Expr, SelectItem, SqlCompiledCache, SqlKind, UnaryOp};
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
        EvalScope::new(self, None).lookup(name).clone()
    }
}

pub(super) enum ValRef<'a> {
    Borrowed(&'a Value),
    Owned(Value),
}

impl std::ops::Deref for ValRef<'_> {
    type Target = Value;
    fn deref(&self) -> &Value {
        match self {
            Self::Borrowed(value) => value,
            Self::Owned(value) => value,
        }
    }
}

impl ValRef<'_> {
    fn into_owned(self) -> Value {
        match self {
            Self::Borrowed(value) => value.clone(),
            Self::Owned(value) => value,
        }
    }

    fn select(self, get: impl FnOnce(&Value) -> Option<&Value>) -> Self {
        match self {
            Self::Borrowed(v) => Self::Borrowed(get(v).unwrap_or(&Value::Null)),
            Self::Owned(v) => Self::Owned(get(&v).cloned().unwrap_or(Value::Null)),
        }
    }
}

struct ForeachFrame<'a> {
    item: &'a Value,
    alias: Option<&'a str>,
    parent: Option<&'a ForeachFrame<'a>>,
}

struct EvalScope<'a> {
    base: &'a EvalContext,
    frame: Option<&'a ForeachFrame<'a>>,
    cache: Option<&'a SqlCompiledCache>,
    validation_payload: Option<&'a Value>,
}

impl<'a> EvalScope<'a> {
    fn new(base: &'a EvalContext, cache: Option<&'a SqlCompiledCache>) -> Self {
        Self {
            base,
            frame: None,
            cache,
            validation_payload: None,
        }
    }

    fn item(&self) -> Option<&'a Value> {
        self.frame
            .map(|f| f.item)
            .or(self.base.foreach_item.as_ref())
    }

    fn lookup(&self, name: &str) -> &'a Value {
        let mut current = self.frame;
        while let Some(frame) = current {
            if name == "item" || frame.alias == Some(name) {
                return frame.item;
            }
            current = frame.parent;
        }
        if name == "payload" {
            if let Some(payload) = self.validation_payload {
                return payload;
            }
        }
        self.base
            .locals
            .get(name)
            .or_else(|| self.base.fields.get(name))
            .or_else(|| self.item()?.get(name))
            .unwrap_or(&Value::Null)
    }
}

pub(crate) fn eval_sql_predicate_ref(
    expr: &Expr,
    cache: Option<&SqlCompiledCache>,
    topic: &str,
    payload: &Value,
) -> bool {
    let mut fields = Map::new();
    fields.insert("topic".into(), Value::String(topic.into()));
    let base = EvalContext::new(topic.into(), fields);
    let scope = EvalScope {
        validation_payload: Some(payload),
        ..EvalScope::new(&base, cache)
    };
    match &*eval_expr_ref(expr, &scope) {
        Value::Null | Value::Bool(false) => false,
        Value::Number(n) => n.as_f64() != Some(0.0),
        _ => true,
    }
}

const MAX_FOREACH_RESULTS: usize = 10_000;
const MAX_FOREACH_VISITS: usize = 50_000;

/// Evaluate SQL, limiting both emitted rows and elements visited across nested loops.
pub fn evaluate_sql(sql: &CompiledSql, ctx: &EvalContext) -> Vec<Value> {
    let scope = EvalScope::new(ctx, Some(&sql.cache));
    if sql
        .where_expr
        .as_ref()
        .is_some_and(|e| !is_truthy(&eval_expr_ref(e, &scope)))
    {
        return Vec::new();
    }
    let mut results = Vec::new();
    let mut visit_budget = MAX_FOREACH_VISITS;
    eval_sql_kind(&sql.kind, &scope, &mut results, &mut visit_budget);
    results
}

fn eval_sql_kind(
    kind: &SqlKind,
    ctx: &EvalScope<'_>,
    results: &mut Vec<Value>,
    visit_budget: &mut usize,
) {
    let (target, alias, incase) = match kind {
        SqlKind::Select { items } => {
            results.push(eval_select_items(items, ctx));
            return;
        }
        SqlKind::Foreach {
            target,
            alias,
            incase,
            ..
        }
        | SqlKind::NestedForeach {
            target,
            alias,
            incase,
            ..
        } => (target, alias.as_deref(), incase),
    };
    let target = eval_expr_ref(target, ctx);
    let mut visit = |item: &Value| {
        *visit_budget -= 1;
        let frame = ForeachFrame {
            item,
            alias,
            parent: ctx.frame,
        };
        let scope = EvalScope {
            frame: Some(&frame),
            ..*ctx
        };
        if incase
            .as_ref()
            .is_none_or(|cond| is_truthy(&eval_expr_ref(cond, &scope)))
        {
            match kind {
                SqlKind::NestedForeach { inner, .. } if *visit_budget > 0 => {
                    eval_sql_kind(inner, &scope, results, visit_budget)
                }
                SqlKind::Foreach { do_items, .. } if do_items.is_empty() => {
                    results.push(wrap_foreach_element(item.clone(), alias))
                }
                SqlKind::Foreach { do_items, .. } => {
                    results.push(eval_select_items(do_items, &scope))
                }
                _ => {}
            }
        }
        *visit_budget == 0 || results.len() >= MAX_FOREACH_RESULTS
    };
    match &*target {
        Value::Array(arr) => {
            arr.iter().any(visit);
        }
        Value::Object(map) => {
            for (key, value) in map {
                let entry = serde_json::json!({"key": key, "value": value});
                if visit(&entry) {
                    break;
                }
            }
        }
        _ => {}
    }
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

fn eval_select_items(items: &[SelectItem], ctx: &EvalScope<'_>) -> Value {
    let mut out = Map::new();
    for item in items {
        match item {
            SelectItem::Wildcard => {
                for (k, v) in &ctx.base.fields {
                    out.insert(k.clone(), v.clone());
                }
                if let Some(Value::Object(obj)) = ctx.item() {
                    for (k, v) in obj {
                        out.insert(k.clone(), v.clone());
                    }
                }
            }
            SelectItem::Expr { expr, alias } => {
                let val = eval_expr_ref(expr, ctx).into_owned();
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
    eval_expr_ref(expr, &EvalScope::new(ctx, None)).into_owned()
}

fn eval_expr_ref<'a>(expr: &'a Expr, ctx: &EvalScope<'a>) -> ValRef<'a> {
    ValRef::Owned(match expr {
        Expr::Literal(v) => return ValRef::Borrowed(v),
        Expr::Ident(name) => return ValRef::Borrowed(ctx.lookup(name)),
        Expr::FieldAccess { base, field } => {
            return eval_expr_ref(base, ctx).select(|v| match v {
                Value::Array(a) => a.get(field.parse::<usize>().ok()?),
                _ => v.get(field),
            })
        }
        Expr::IndexAccess { base, index } => {
            let index = eval_expr_ref(index, ctx);
            return eval_expr_ref(base, ctx).select(|v| index_value(v, &index));
        }
        Expr::Unary { op, expr } => eval_unary(op, expr, ctx),
        Expr::Binary { left, op, right } => eval_binary(left, op, right, ctx),
        Expr::IsNull { expr, negated } => {
            let is_null = eval_expr_ref(expr, ctx).is_null();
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
            let l = eval_expr_ref(expr, ctx);
            let p = eval_expr_ref(pattern, ctx);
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
        } => return eval_case(operand.as_deref(), when_clauses, else_expr.as_deref(), ctx),
        Expr::FunctionCall { name, args } => {
            let eval_args: Vec<_> = args.iter().map(|a| eval_expr_ref(a, ctx)).collect();
            eval_builtin(name, &eval_args, &ctx.base.topic, ctx.cache)
        }
    })
}

fn index_value<'a>(base: &'a Value, index: &Value) -> Option<&'a Value> {
    match (base, index) {
        (Value::Array(arr), Value::Number(n)) => {
            let i = n.as_i64()?;
            arr.get(if i < 0 {
                arr.len().checked_sub(i.unsigned_abs() as usize)?
            } else {
                i as usize
            })
        }
        (Value::Object(map), Value::String(k)) => map.get(k),
        (Value::Object(map), Value::Number(n)) => map.get(&n.to_string()),
        _ => None,
    }
}

fn eval_unary(op: &UnaryOp, expr: &Expr, ctx: &EvalScope<'_>) -> Value {
    let val = eval_expr_ref(expr, ctx);
    match op {
        UnaryOp::Not => Value::Bool(!is_truthy(&val)),
        UnaryOp::Pos => match &*val {
            Value::Number(n) => Value::Number(n.clone()),
            _ => Value::Null,
        },
        UnaryOp::Neg => match &*val {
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

fn eval_binary(left: &Expr, op: &BinaryOp, right: &Expr, ctx: &EvalScope<'_>) -> Value {
    match op {
        BinaryOp::And => Value::Bool(
            is_truthy(&eval_expr_ref(left, ctx)) && is_truthy(&eval_expr_ref(right, ctx)),
        ),
        BinaryOp::Or => Value::Bool(
            is_truthy(&eval_expr_ref(left, ctx)) || is_truthy(&eval_expr_ref(right, ctx)),
        ),
        BinaryOp::Eq => Value::Bool(values_equal(
            &eval_expr_ref(left, ctx),
            &eval_expr_ref(right, ctx),
        )),
        BinaryOp::Ne => Value::Bool(!values_equal(
            &eval_expr_ref(left, ctx),
            &eval_expr_ref(right, ctx),
        )),
        BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => Value::Bool(compare_ordered(
            &eval_expr_ref(left, ctx),
            op,
            &eval_expr_ref(right, ctx),
        )),
        BinaryOp::TopicMatch => match (
            eval_expr_ref(left, ctx).as_str(),
            eval_expr_ref(right, ctx).as_str(),
        ) {
            (Some(topic), Some(filter)) => Value::Bool(topic_matches(topic, filter)),
            _ => Value::Bool(false),
        },
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
            eval_arithmetic(&eval_expr_ref(left, ctx), op, &eval_expr_ref(right, ctx))
        }
    }
}

fn eval_in_list(expr: &Expr, list: &[Expr], negated: bool, ctx: &EvalScope<'_>) -> Value {
    let val = eval_expr_ref(expr, ctx);
    let found = if list.len() == 1 {
        let item = eval_expr_ref(&list[0], ctx);
        match &*item {
            Value::Array(arr) => arr.iter().any(|el| values_equal(&val, el)),
            other => values_equal(&val, other),
        }
    } else {
        list.iter()
            .any(|candidate| values_equal(&val, &eval_expr_ref(candidate, ctx)))
    };
    Value::Bool(if negated { !found } else { found })
}

fn eval_case<'a>(
    operand: Option<&'a Expr>,
    when_clauses: &'a [(Expr, Expr)],
    else_expr: Option<&'a Expr>,
    ctx: &EvalScope<'a>,
) -> ValRef<'a> {
    if let Some(op_expr) = operand {
        let target = eval_expr_ref(op_expr, ctx);
        for (when_e, then_e) in when_clauses {
            if values_equal(&target, &eval_expr_ref(when_e, ctx)) {
                return eval_expr_ref(then_e, ctx);
            }
        }
    } else {
        for (cond_e, then_e) in when_clauses {
            if is_truthy(&eval_expr_ref(cond_e, ctx)) {
                return eval_expr_ref(then_e, ctx);
            }
        }
    }
    else_expr
        .map(|e| eval_expr_ref(e, ctx))
        .unwrap_or(ValRef::Borrowed(&Value::Null))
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

#[test]
fn literal_caches_and_borrowed_json_paths() {
    let sql = super::parse_emqx_sql(
        r#"SELECT payload.items[0].name AS label,
        regex_extract(payload.txt, '(') AS invalid, json_path(payload, '$.items[*]') AS items
        FROM "t" WHERE regex_match(payload.txt, '^x')"#,
    )
    .unwrap();
    assert!(sql.cache.regexes["("].is_none());
    assert!(sql.cache.regexes["^x"].is_some());
    assert!(sql.cache.paths.contains_key("$.items[*]"));
    let mut cloned = sql.clone();
    cloned.cache = SqlCompiledCache::default();
    assert_eq!(cloned, sql);
    let mut ctx = EvalContext::new("t".into(), Map::new());
    ctx.fields.insert(
        "payload".into(),
        serde_json::json!({"items":[{"name":"sensor"}],"txt":"x"}),
    );
    let SqlKind::Select { items } = &sql.kind else {
        unreachable!()
    };
    let SelectItem::Expr { expr, .. } = &items[0] else {
        unreachable!()
    };
    let scope = EvalScope::new(&ctx, Some(&sql.cache));
    let ValRef::Borrowed(value) = eval_expr_ref(expr, &scope) else {
        panic!("expected a borrowed payload field")
    };
    assert!(std::ptr::eq(
        value,
        &ctx.fields["payload"]["items"][0]["name"]
    ));
    assert_eq!(evaluate_sql(&sql, &ctx), evaluate_sql(&cloned, &ctx));
}

#[test]
fn wildcard_expansion_has_a_visit_limit() {
    let sql =
        super::parse_emqx_sql(r#"SELECT length(json_path(payload, '$[*]')) AS count FROM "t""#)
            .unwrap();
    let mut ctx = EvalContext::new("t".into(), Map::new());
    ctx.fields
        .insert("payload".into(), Value::Array(vec![Value::Null; 100_000]));
    assert_eq!(evaluate_sql(&sql, &ctx)[0]["count"], 50_000);
}
