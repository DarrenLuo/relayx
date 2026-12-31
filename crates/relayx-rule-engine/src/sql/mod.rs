//! Full EMQX SQL Lexer, Recursive-Descent Parser, AST, and Evaluator.
//!
//! Mirrors EMQX's `emqx_rule_sqlparser` & `emqx_rule_funcs` with support for `SELECT`,
//! single and nested `FOREACH ... DO ... INCASE`, `CASE WHEN ... THEN ... ELSE ... END`,
//! nested JSON paths, array indexing, `LIKE`, `IN`, `IS NULL`, `=~`, arithmetic,
//! 50+ EMQX built-ins, and `$events/*` lifecycle event topics.

mod builtins;
mod builtins_coll;
mod builtins_ext;
mod eval;
mod parser;

pub use builtins::md5_hex;
pub use eval::{eval_expr, evaluate_sql, sql_like_match, EvalContext};

use builtins_coll::CompiledJsonPath;
pub(crate) use eval::eval_sql_predicate_ref;
use regex_automata::meta::Regex;
use relayx_proto::topic_matches;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;

/// Lifecycle event topic emitted when an MQTT client connects.
pub const EVENT_CLIENT_CONNECTED: &str = "$events/client_connected";
/// Lifecycle event topic emitted when an MQTT client disconnects.
pub const EVENT_CLIENT_DISCONNECTED: &str = "$events/client_disconnected";
/// Lifecycle event topic emitted when a client subscribes to a topic filter.
pub const EVENT_SESSION_SUBSCRIBED: &str = "$events/session_subscribed";
/// Lifecycle event topic emitted when a client unsubscribes from a topic filter.
pub const EVENT_SESSION_UNSUBSCRIBED: &str = "$events/session_unsubscribed";
/// Lifecycle event topic emitted when a message is delivered to a subscriber.
pub const EVENT_MESSAGE_DELIVERED: &str = "$events/message_delivered";
/// Lifecycle event topic emitted when a QoS 1/2 message is acknowledged.
pub const EVENT_MESSAGE_ACKED: &str = "$events/message_acked";
/// Lifecycle event topic emitted when a message is dropped by the broker.
pub const EVENT_MESSAGE_DROPPED: &str = "$events/message_dropped";

/// Complete list of supported EMQX `$events/*` lifecycle event topics.
pub const ALL_EVENT_TOPICS: &[&str] = &[
    EVENT_CLIENT_CONNECTED,
    EVENT_CLIENT_DISCONNECTED,
    EVENT_SESSION_SUBSCRIBED,
    EVENT_SESSION_UNSUBSCRIBED,
    EVENT_MESSAGE_DELIVERED,
    EVENT_MESSAGE_ACKED,
    EVENT_MESSAGE_DROPPED,
];

/// Returns `true` if the topic filter targets an EMQX `$events/...` lifecycle topic.
#[inline]
pub fn is_event_topic(topic: &str) -> bool {
    topic.starts_with("$events/")
}

/// Parsed and validated EMQX SQL rule statement AST.
#[derive(Debug, Clone)]
pub struct CompiledSql {
    /// Statement body (`SELECT`, `FOREACH`, or nested `FOREACH`).
    pub kind: SqlKind,
    /// MQTT topic filters declared in the `FROM` clause.
    pub from_topics: Vec<String>,
    /// Optional top-level `WHERE` predicate expression.
    pub where_expr: Option<Expr>,
    pub(crate) cache: SqlCompiledCache,
}

impl PartialEq for CompiledSql {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.from_topics == other.from_topics
            && self.where_expr == other.where_expr
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct SqlCompiledCache {
    regexes: HashMap<String, Option<Arc<Regex>>>,
    paths: HashMap<String, Arc<CompiledJsonPath>>,
}

impl CompiledSql {
    /// Returns `true` if `topic` matches any topic filter in the `FROM` clause.
    pub fn matches_topic(&self, topic: &str) -> bool {
        self.from_topics.iter().any(|f| topic_matches(topic, f))
    }

    /// Returns `true` if any `FROM` filter targets an `$events/*` lifecycle topic.
    pub fn has_event_topics(&self) -> bool {
        self.from_topics.iter().any(|f| is_event_topic(f))
    }
}

/// Top-level statement kind in an EMQX SQL rule.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlKind {
    /// Standard `SELECT items FROM ... [WHERE ...]`.
    Select {
        /// Projected columns and aliases.
        items: Vec<SelectItem>,
    },
    /// Single-level `FOREACH target [AS alias] [DO items] [INCASE cond] FROM ... [WHERE ...]`.
    Foreach {
        /// Expression yielding an array or object to iterate.
        target: Expr,
        /// Optional loop variable alias (defaults to `item`).
        alias: Option<String>,
        /// Optional `DO` projection items evaluated per element.
        do_items: Vec<SelectItem>,
        /// Optional `INCASE` per-element filter predicate.
        incase: Option<Expr>,
    },
    /// Nested multi-level `FOREACH outer [AS a] DO FOREACH inner ... FROM ... [WHERE ...]`.
    NestedForeach {
        /// Outer loop target expression.
        target: Expr,
        /// Optional outer loop variable alias.
        alias: Option<String>,
        /// Optional outer loop `INCASE` filter predicate.
        incase: Option<Expr>,
        /// Inner `FOREACH` (or further nested `FOREACH`) body.
        inner: Box<SqlKind>,
    },
}

/// Single projection element inside a `SELECT` or `FOREACH ... DO` list.
#[derive(Debug, Clone, PartialEq)]
pub enum SelectItem {
    /// Wildcard `*` copying all fields from the current scope.
    Wildcard,
    /// Computed expression with optional `AS alias`.
    Expr {
        /// Expression to evaluate.
        expr: Expr,
        /// Optional output field alias.
        alias: Option<String>,
    },
}

/// Binary operators supported by the EMQX SQL expression grammar.
#[derive(Debug, Clone, PartialEq)]
pub enum BinaryOp {
    /// Logical disjunction (`OR`).
    Or,
    /// Logical conjunction (`AND`).
    And,
    /// Equality (`=` or `==`).
    Eq,
    /// Inequality (`!=` or `<>`).
    Ne,
    /// Strictly less than (`<`).
    Lt,
    /// Less than or equal (`<=`).
    Le,
    /// Strictly greater than (`>`).
    Gt,
    /// Greater than or equal (`>=`).
    Ge,
    /// MQTT topic filter match (`=~`).
    TopicMatch,
    /// Numeric addition (`+`).
    Add,
    /// Numeric subtraction (`-`).
    Sub,
    /// Numeric multiplication (`*`).
    Mul,
    /// Numeric division (`/`).
    Div,
    /// Numeric remainder (`%`).
    Mod,
}

/// Unary prefix operators supported by the EMQX SQL expression grammar.
#[derive(Debug, Clone, PartialEq)]
pub enum UnaryOp {
    /// Logical negation (`NOT` / `!`).
    Not,
    /// Arithmetic negation (`-x`).
    Neg,
    /// Arithmetic identity (`+x`).
    Pos,
}

/// Expression AST node in EMQX SQL.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    /// Constant JSON literal (`null`, bool, number, or string).
    Literal(Value),
    /// Identifier referencing a local or event field.
    Ident(String),
    /// Dotted field traversal (`base.field`).
    FieldAccess {
        /// Base object or array expression.
        base: Box<Expr>,
        /// Field name or numeric index string.
        field: String,
    },
    /// Bracketed index or key lookup (`base[index]`).
    IndexAccess {
        /// Base array or object expression.
        base: Box<Expr>,
        /// Index or key expression.
        index: Box<Expr>,
    },
    /// Built-in SQL function invocation (`name(arg1, ...)`).
    FunctionCall {
        /// Lowercased function name.
        name: String,
        /// Evaluated argument expressions.
        args: Vec<Expr>,
    },
    /// Unary prefix operation.
    Unary {
        /// Operator kind.
        op: UnaryOp,
        /// Inner expression.
        expr: Box<Expr>,
    },
    /// Binary infix operation.
    Binary {
        /// Left-hand operand.
        left: Box<Expr>,
        /// Operator kind.
        op: BinaryOp,
        /// Right-hand operand.
        right: Box<Expr>,
    },
    /// `IS [NOT] NULL` check.
    IsNull {
        /// Target expression.
        expr: Box<Expr>,
        /// `true` for `IS NOT NULL`.
        negated: bool,
    },
    /// `[NOT] IN (a, b, ...)` membership predicate.
    InList {
        /// Target expression.
        expr: Box<Expr>,
        /// Candidate expressions.
        list: Vec<Expr>,
        /// `true` for `NOT IN`.
        negated: bool,
    },
    /// `[NOT] LIKE pattern` wildcard match predicate.
    Like {
        /// Target string expression.
        expr: Box<Expr>,
        /// Pattern expression supporting `%`, `_`, and `\`.
        pattern: Box<Expr>,
        /// `true` for `NOT LIKE`.
        negated: bool,
    },
    /// Simple or searched `CASE [operand] WHEN ... THEN ... [ELSE ...] END`.
    Case {
        /// Optional comparison operand for simple `CASE operand WHEN ...`.
        operand: Option<Box<Expr>>,
        /// Ordered `(condition_or_value, result)` branches.
        when_clauses: Vec<(Expr, Expr)>,
        /// Optional fallback expression.
        else_expr: Option<Box<Expr>>,
    },
}

/// Parse an EMQX SQL statement (`SELECT ...` or `FOREACH ...`) into a [`CompiledSql`] AST.
pub fn parse_emqx_sql(sql: &str) -> Result<CompiledSql, String> {
    parser::parse_emqx_sql(sql)
}

/// Render `${field}` and nested `${payload.temp}` placeholders against a JSON object.
pub fn render_template(tpl: &str, data: &Value) -> String {
    CompiledTemplate::new(tpl).render(data)
}

#[derive(Debug)]
enum Segment {
    Literal(String),
    Placeholder(String),
}

#[derive(Debug)]
pub(crate) struct CompiledTemplate {
    segments: Vec<Segment>,
    pub(crate) has_placeholders: bool,
    pub(crate) uses_payload: bool,
}

impl CompiledTemplate {
    pub(crate) fn new(mut input: &str) -> Self {
        let mut segments = Vec::new();
        let mut has_placeholders = false;
        let mut uses_payload = false;
        while let Some((literal, rest)) = input.split_once("${") {
            let Some((key, tail)) = rest.split_once('}') else {
                break;
            };
            if !literal.is_empty() {
                segments.push(Segment::Literal(literal.into()));
            }
            has_placeholders = true;
            uses_payload |= key == "payload" || key.starts_with("payload.");
            segments.push(Segment::Placeholder(key.into()));
            input = tail;
        }
        if !input.is_empty() {
            segments.push(Segment::Literal(input.into()));
        }
        Self {
            segments,
            has_placeholders,
            uses_payload,
        }
    }

    pub(crate) fn render(&self, data: &Value) -> String {
        self.render_with(|key| lookup_json_path(data, key).map(builtins::value_to_string))
    }

    pub(crate) fn render_with(&self, mut lookup: impl FnMut(&str) -> Option<String>) -> String {
        let mut out = String::new();
        for segment in &self.segments {
            match segment {
                Segment::Literal(text) => out.push_str(text),
                Segment::Placeholder(key) => match lookup(key) {
                    Some(value) => out.push_str(&value),
                    None => {
                        out.push_str("${");
                        out.push_str(key);
                        out.push('}');
                    }
                },
            }
        }
        out
    }
}

/// Resolve a dot-separated field/array path (e.g. `payload.items.0.name`) inside a JSON [`Value`].
pub fn lookup_json_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    if let Some(obj) = root.as_object() {
        if let Some(direct) = obj.get(path) {
            return Some(direct);
        }
    }
    let mut cur = root;
    for seg in path.split('.') {
        match cur {
            Value::Object(m) => cur = m.get(seg)?,
            Value::Array(arr) => {
                let idx = seg.parse::<usize>().ok()?;
                cur = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(cur)
}
