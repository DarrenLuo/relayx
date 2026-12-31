//! EMQX SQL parser powered by `sqlparser` (`0.55`) with lightweight EMQX preprocessing
//! for `FOREACH ... DO ... INCASE ...`, MQTT topic filters in `FROM`, and `=~` topic matching.

use super::{
    builtins_coll::CompiledJsonPath, builtins_ext::compile_bounded_regex, SqlCompiledCache,
};
use super::{BinaryOp, CompiledSql, Expr, SelectItem, SqlKind, UnaryOp};
use serde_json::{Number, Value};
use sqlparser::ast::{
    self, AccessExpr, BinaryOperator, FunctionArg, FunctionArgExpr, FunctionArguments, Subscript,
    UnaryOperator,
};
use sqlparser::dialect::GenericDialect;
use sqlparser::keywords::Keyword;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Token, Tokenizer, Word};
use std::sync::Arc;

const MAX_SQL_RECURSION: usize = 64;
const MAX_FOREACH_DEPTH: usize = 8;

/// Parse an EMQX SQL `SELECT` or (possibly nested) `FOREACH` rule statement.
pub(super) fn parse_emqx_sql(sql: &str) -> Result<CompiledSql, String> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err("empty SQL statement".into());
    }
    let raw = Tokenizer::new(&GenericDialect {}, trimmed)
        .tokenize()
        .map_err(|e| format!("SQL tokenize error: {}", e))?;
    let tokens = normalize_emqx_tokens(raw);
    if tokens.is_empty() {
        return Err("empty SQL statement".into());
    }

    let mut sql = if is_word(&tokens[0], "SELECT") {
        parse_select_statement(&tokens)
    } else if is_word(&tokens[0], "FOREACH") {
        parse_foreach_statement(&tokens)
    } else {
        Err(format!(
            "EMQX SQL must start with SELECT or FOREACH, found '{}'",
            tokens[0]
        ))
    }?;
    sql.cache.visit_kind(&sql.kind);
    if let Some(expr) = &sql.where_expr {
        sql.cache.visit_expr(expr);
    }
    Ok(sql)
}

impl SqlCompiledCache {
    fn visit_kind(&mut self, kind: &SqlKind) {
        let items = match kind {
            SqlKind::Select { items } => items,
            SqlKind::Foreach {
                target,
                incase,
                do_items,
                ..
            } => {
                self.visit_expr(target);
                if let Some(cond) = incase {
                    self.visit_expr(cond);
                }
                do_items
            }
            SqlKind::NestedForeach {
                target,
                incase,
                inner,
                ..
            } => {
                self.visit_expr(target);
                if let Some(cond) = incase {
                    self.visit_expr(cond);
                }
                self.visit_kind(inner);
                return;
            }
        };
        for item in items {
            if let SelectItem::Expr { expr, .. } = item {
                self.visit_expr(expr);
            }
        }
    }

    fn visit_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::Ident(_) | Expr::Literal(_) => {}
            Expr::FieldAccess { base, .. }
            | Expr::Unary { expr: base, .. }
            | Expr::IsNull { expr: base, .. } => self.visit_expr(base),
            Expr::IndexAccess {
                base: left,
                index: right,
            }
            | Expr::Like {
                expr: left,
                pattern: right,
                ..
            }
            | Expr::Binary { left, right, .. } => {
                self.visit_expr(left);
                self.visit_expr(right);
            }
            Expr::Case {
                operand,
                when_clauses,
                else_expr,
            } => {
                if let Some(op) = operand {
                    self.visit_expr(op);
                }
                for (cond, value) in when_clauses {
                    self.visit_expr(cond);
                    self.visit_expr(value);
                }
                if let Some(other) = else_expr {
                    self.visit_expr(other);
                }
            }
            Expr::InList { expr, list, .. } => {
                self.visit_expr(expr);
                for arg in list {
                    self.visit_expr(arg);
                }
            }
            Expr::FunctionCall { name, args } => {
                for arg in args {
                    self.visit_expr(arg);
                }
                if let Some(Expr::Literal(Value::String(s))) = args.get(1) {
                    match name.as_str() {
                        "regex_match" | "regex_extract" | "regex_replace" => {
                            self.regexes
                                .entry(s.clone())
                                .or_insert_with(|| compile_bounded_regex(s).map(Arc::new));
                        }
                        "json_path" => {
                            self.paths
                                .entry(s.clone())
                                .or_insert_with(|| Arc::new(CompiledJsonPath::new(s)));
                        }
                        _ => {}
                    }
                }
            }
        }
    }
}

fn normalize_emqx_tokens(raw: Vec<Token>) -> Vec<Token> {
    let mut non_ws: Vec<Token> = raw
        .into_iter()
        .filter(|t| !matches!(t, Token::Whitespace(_)))
        .collect();
    // Strip trailing semicolons.
    while matches!(non_ws.last(), Some(Token::SemiColon)) {
        non_ws.pop();
    }
    let mut out = Vec::with_capacity(non_ws.len());
    let mut i = 0;
    while i < non_ws.len() {
        if matches!(non_ws[i], Token::Eq) && matches!(non_ws.get(i + 1), Some(Token::Tilde)) {
            // Normalize EMQX `=~` topic match operator to PostgreSQL-style `~` (`PGRegexMatch`).
            out.push(Token::Tilde);
            i += 2;
        } else if matches!(non_ws[i], Token::DoubleEq) {
            out.push(Token::Eq);
            i += 1;
        } else if matches!(non_ws[i], Token::ExclamationMark) {
            out.push(Token::Word(Word {
                value: "NOT".into(),
                quote_style: None,
                keyword: Keyword::NOT,
            }));
            i += 1;
        } else {
            out.push(non_ws[i].clone());
            i += 1;
        }
    }
    out
}

fn parse_select_statement(tokens: &[Token]) -> Result<CompiledSql, String> {
    let from_idx = find_top_level_word(tokens, 1, "FROM")
        .ok_or_else(|| "SELECT statement missing FROM clause".to_string())?;
    let proj_tokens = &tokens[1..from_idx];
    if proj_tokens.is_empty() {
        return Err("SELECT clause cannot be empty".into());
    }
    let (from_topics, where_expr) = parse_from_and_where(&tokens[from_idx + 1..])?;
    let items = parse_select_items(proj_tokens)?;
    Ok(CompiledSql {
        cache: SqlCompiledCache::default(),
        kind: SqlKind::Select { items },
        from_topics,
        where_expr,
    })
}

fn parse_foreach_statement(tokens: &[Token]) -> Result<CompiledSql, String> {
    let from_idx = find_top_level_word(tokens, 1, "FROM")
        .ok_or_else(|| "FOREACH statement missing FROM clause".to_string())?;
    let (from_topics, where_expr) = parse_from_and_where(&tokens[from_idx + 1..])?;
    let kind = parse_foreach_body(&tokens[..from_idx], 0)?;
    Ok(CompiledSql {
        cache: SqlCompiledCache::default(),
        kind,
        from_topics,
        where_expr,
    })
}

fn parse_foreach_body(tokens: &[Token], depth: usize) -> Result<SqlKind, String> {
    if depth >= MAX_FOREACH_DEPTH {
        return Err("FOREACH nesting exceeds maximum depth".into());
    }
    if !tokens.first().is_some_and(|t| is_word(t, "FOREACH")) {
        return Err("expected FOREACH keyword".into());
    }
    let body = &tokens[1..];
    let do_idx = find_top_level_word(body, 0, "DO");

    let (head, tail) = match do_idx {
        Some(idx) => (&body[..idx], Some(&body[idx + 1..])),
        None => (body, None),
    };

    // Head can be `<target> [AS <alias>] [INCASE <cond>]`
    let (target_alias_slice, mut incase_expr) = match find_top_level_word(head, 0, "INCASE") {
        Some(inc_idx) => {
            let cond = parse_expr_tokens(&head[inc_idx + 1..])?;
            (&head[..inc_idx], Some(cond))
        }
        None => (head, None),
    };
    let (target, alias) = parse_target_and_alias(target_alias_slice)?;

    let Some(do_tail) = tail else {
        return Ok(SqlKind::Foreach {
            target,
            alias,
            do_items: Vec::new(),
            incase: incase_expr,
        });
    };

    // Check for nested `DO FOREACH ...` or `DO (FOREACH ...) [INCASE <outer_cond>]`.
    if do_tail.first().is_some_and(|t| is_word(t, "FOREACH")) {
        let inner = parse_foreach_body(do_tail, depth + 1)?;
        return Ok(SqlKind::NestedForeach {
            target,
            alias,
            incase: incase_expr,
            inner: Box::new(inner),
        });
    }
    if matches!(do_tail.first(), Some(Token::LParen)) {
        if let Some(close_idx) = find_matching_rparen(do_tail, 0) {
            let inside = &do_tail[1..close_idx];
            if inside.first().is_some_and(|t| is_word(t, "FOREACH")) {
                let inner = parse_foreach_body(inside, depth + 1)?;
                let after = &do_tail[close_idx + 1..];
                if !after.is_empty() {
                    if !is_word(&after[0], "INCASE") {
                        return Err(format!(
                            "unexpected token '{}' after parenthesized FOREACH",
                            after[0]
                        ));
                    }
                    let trailing = parse_expr_tokens(&after[1..])?;
                    incase_expr = combine_incase(incase_expr, trailing);
                }
                return Ok(SqlKind::NestedForeach {
                    target,
                    alias,
                    incase: incase_expr,
                    inner: Box::new(inner),
                });
            }
        }
    }

    // Standard `DO <items> [INCASE <cond>]`
    let (items_slice, trailing_incase) = match find_top_level_word(do_tail, 0, "INCASE") {
        Some(inc_idx) => {
            let cond = parse_expr_tokens(&do_tail[inc_idx + 1..])?;
            (&do_tail[..inc_idx], Some(cond))
        }
        None => (do_tail, None),
    };
    if let Some(cond) = trailing_incase {
        incase_expr = combine_incase(incase_expr, cond);
    }
    let do_items = parse_select_items(items_slice)?;
    Ok(SqlKind::Foreach {
        target,
        alias,
        do_items,
        incase: incase_expr,
    })
}

fn combine_incase(existing: Option<Expr>, extra: Expr) -> Option<Expr> {
    Some(match existing {
        Some(prev) => Expr::Binary {
            left: Box::new(prev),
            op: BinaryOp::And,
            right: Box::new(extra),
        },
        None => extra,
    })
}

fn parse_target_and_alias(tokens: &[Token]) -> Result<(Expr, Option<String>), String> {
    if tokens.is_empty() {
        return Err("FOREACH target expression cannot be empty".into());
    }
    if let Some(as_idx) = find_top_level_word(tokens, 0, "AS") {
        let alias_toks = &tokens[as_idx + 1..];
        if alias_toks.len() != 1 {
            return Err("expected single identifier after FOREACH ... AS".into());
        }
        let alias = token_as_ident(&alias_toks[0])?;
        let target = parse_expr_tokens(&tokens[..as_idx])?;
        Ok((target, Some(alias)))
    } else {
        Ok((parse_expr_tokens(tokens)?, None))
    }
}

fn parse_from_and_where(tokens: &[Token]) -> Result<(Vec<String>, Option<Expr>), String> {
    let (from_slice, where_expr) = match find_top_level_word(tokens, 0, "WHERE") {
        Some(w_idx) => {
            let cond = parse_expr_tokens(&tokens[w_idx + 1..])?;
            (&tokens[..w_idx], Some(cond))
        }
        None => (tokens, None),
    };
    if from_slice.is_empty() {
        return Err("FROM clause must specify at least one topic filter".into());
    }
    let mut topics = Vec::new();
    for group in from_slice.split(|t| matches!(t, Token::Comma)) {
        if group.is_empty() {
            return Err("empty topic filter in FROM clause".into());
        }
        let topic = extract_topic_filter(group)?;
        topics.push(topic);
    }
    Ok((topics, where_expr))
}

fn extract_topic_filter(tokens: &[Token]) -> Result<String, String> {
    if tokens.len() == 1 {
        match &tokens[0] {
            Token::SingleQuotedString(s) | Token::DoubleQuotedString(s) => return Ok(s.clone()),
            Token::Word(w) => return Ok(w.value.clone()),
            other => {
                return Err(format!(
                    "expected topic filter in FROM clause, found '{}'",
                    other
                ));
            }
        }
    }
    // Support unquoted MQTT topic patterns like `sensors/+/temp` or `$events/client_connected`.
    let mut s = String::new();
    for tok in tokens {
        match tok {
            Token::SingleQuotedString(v) | Token::DoubleQuotedString(v) => s.push_str(v),
            Token::Word(w) => s.push_str(&w.value),
            Token::Div => s.push('/'),
            Token::Plus => s.push('+'),
            Token::Sharp => s.push('#'),
            Token::Minus => s.push('-'),
            Token::Period => s.push('.'),
            Token::Number(n, _) => s.push_str(n),
            other => {
                return Err(format!(
                    "unexpected token '{}' inside FROM topic filter",
                    other
                ));
            }
        }
    }
    if s.is_empty() {
        return Err("empty topic filter in FROM clause".into());
    }
    Ok(s)
}

fn parse_select_items(tokens: &[Token]) -> Result<Vec<SelectItem>, String> {
    if tokens.is_empty() {
        return Err("projection list cannot be empty".into());
    }
    let dialect = GenericDialect {};
    let mut wrapped = Vec::with_capacity(tokens.len() + 1);
    wrapped.push(Token::Word(Word {
        value: "SELECT".into(),
        quote_style: None,
        keyword: Keyword::SELECT,
    }));
    wrapped.extend_from_slice(tokens);

    let mut parser = Parser::new(&dialect)
        .with_recursion_limit(MAX_SQL_RECURSION)
        .with_tokens(wrapped);
    let select = parser
        .parse_select()
        .map_err(|e| format!("SQL projection parse error: {}", e))?;
    if !matches!(parser.peek_token().token, Token::EOF) {
        return Err(format!(
            "unexpected trailing token '{}' in projection list",
            parser.peek_token().token
        ));
    }

    let mut items = Vec::with_capacity(select.projection.len());
    for proj in select.projection {
        match proj {
            ast::SelectItem::Wildcard(_) => items.push(SelectItem::Wildcard),
            ast::SelectItem::UnnamedExpr(e) => items.push(SelectItem::Expr {
                expr: convert_expr(&e)?,
                alias: None,
            }),
            ast::SelectItem::ExprWithAlias { expr, alias } => items.push(SelectItem::Expr {
                expr: convert_expr(&expr)?,
                alias: Some(alias.value),
            }),
            other => {
                return Err(format!("unsupported SELECT projection '{}'", other));
            }
        }
    }
    Ok(items)
}

fn parse_expr_tokens(tokens: &[Token]) -> Result<Expr, String> {
    if tokens.is_empty() {
        return Err("expected SQL expression".into());
    }
    let dialect = GenericDialect {};
    let mut parser = Parser::new(&dialect)
        .with_recursion_limit(MAX_SQL_RECURSION)
        .with_tokens(tokens.to_vec());
    let ast_expr = parser
        .parse_expr()
        .map_err(|e| format!("SQL expression parse error: {}", e))?;
    if !matches!(parser.peek_token().token, Token::EOF) {
        return Err(format!(
            "unexpected trailing token '{}' in expression",
            parser.peek_token().token
        ));
    }
    convert_expr(&ast_expr)
}

fn convert_expr(expr: &ast::Expr) -> Result<Expr, String> {
    match expr {
        ast::Expr::Identifier(id) => Ok(Expr::Ident(id.value.clone())),
        ast::Expr::CompoundIdentifier(ids) => convert_compound_ident(ids),
        ast::Expr::CompoundFieldAccess { root, access_chain } => {
            convert_field_access(root, access_chain)
        }
        ast::Expr::Value(val) => convert_literal(&val.value),
        ast::Expr::Nested(inner) => convert_expr(inner),
        ast::Expr::UnaryOp { op, expr } => convert_unary(*op, expr),
        ast::Expr::BinaryOp { left, op, right } => convert_binary(left, op, right),
        ast::Expr::IsNull(inner) => Ok(Expr::IsNull {
            expr: Box::new(convert_expr(inner)?),
            negated: false,
        }),
        ast::Expr::IsNotNull(inner) => Ok(Expr::IsNull {
            expr: Box::new(convert_expr(inner)?),
            negated: true,
        }),
        ast::Expr::InList {
            expr,
            list,
            negated,
        } => {
            let mut items = Vec::with_capacity(list.len());
            for item in list {
                items.push(convert_expr(item)?);
            }
            Ok(Expr::InList {
                expr: Box::new(convert_expr(expr)?),
                list: items,
                negated: *negated,
            })
        }
        ast::Expr::Like {
            negated,
            expr,
            pattern,
            ..
        } => Ok(Expr::Like {
            expr: Box::new(convert_expr(expr)?),
            pattern: Box::new(convert_expr(pattern)?),
            negated: *negated,
        }),
        ast::Expr::Function(func) => convert_function(func),
        ast::Expr::Case {
            operand,
            conditions,
            else_result,
        } => convert_case(operand.as_deref(), conditions, else_result.as_deref()),
        other => convert_special_sql_func(other),
    }
}

fn convert_special_sql_func(expr: &ast::Expr) -> Result<Expr, String> {
    match expr {
        ast::Expr::Floor { expr, .. } => Ok(Expr::FunctionCall {
            name: "floor".into(),
            args: vec![convert_expr(expr)?],
        }),
        ast::Expr::Ceil { expr, .. } => Ok(Expr::FunctionCall {
            name: "ceil".into(),
            args: vec![convert_expr(expr)?],
        }),
        ast::Expr::Trim { expr, .. } => Ok(Expr::FunctionCall {
            name: "trim".into(),
            args: vec![convert_expr(expr)?],
        }),
        ast::Expr::Substring {
            expr,
            substring_from,
            substring_for,
            ..
        } => {
            let mut args = vec![convert_expr(expr)?];
            if let Some(from) = substring_from {
                args.push(convert_expr(from)?);
            }
            if let Some(len) = substring_for {
                args.push(convert_expr(len)?);
            }
            Ok(Expr::FunctionCall {
                name: "substr".into(),
                args,
            })
        }
        other => Err(format!("unsupported SQL expression: {}", other)),
    }
}

fn convert_compound_ident(ids: &[ast::Ident]) -> Result<Expr, String> {
    let mut iter = ids.iter();
    let first = iter
        .next()
        .ok_or_else(|| "empty compound identifier".to_string())?;
    let mut cur = Expr::Ident(first.value.clone());
    for seg in iter {
        cur = Expr::FieldAccess {
            base: Box::new(cur),
            field: seg.value.clone(),
        };
    }
    Ok(cur)
}

fn convert_field_access(root: &ast::Expr, chain: &[AccessExpr]) -> Result<Expr, String> {
    let mut cur = convert_expr(root)?;
    for step in chain {
        match step {
            AccessExpr::Dot(ast::Expr::Identifier(id)) => {
                cur = Expr::FieldAccess {
                    base: Box::new(cur),
                    field: id.value.clone(),
                };
            }
            AccessExpr::Dot(ast::Expr::Value(v)) => {
                cur = Expr::FieldAccess {
                    base: Box::new(cur),
                    field: v.value.to_string(),
                };
            }
            AccessExpr::Subscript(Subscript::Index { index }) => {
                cur = Expr::IndexAccess {
                    base: Box::new(cur),
                    index: Box::new(convert_expr(index)?),
                };
            }
            other => {
                return Err(format!("unsupported field/index access '{}'", other));
            }
        }
    }
    Ok(cur)
}

fn convert_literal(val: &ast::Value) -> Result<Expr, String> {
    let json_val = match val {
        ast::Value::Null => Value::Null,
        ast::Value::Boolean(b) => Value::Bool(*b),
        ast::Value::SingleQuotedString(s) | ast::Value::DoubleQuotedString(s) => {
            Value::String(s.clone())
        }
        ast::Value::Number(raw, _) => {
            if let Ok(i) = raw.parse::<i64>() {
                Value::Number(i.into())
            } else if let Ok(u) = raw.parse::<u64>() {
                Value::Number(u.into())
            } else if let Ok(f) = raw.parse::<f64>() {
                Number::from_f64(f)
                    .map(Value::Number)
                    .ok_or_else(|| format!("non-finite numeric literal '{}'", raw))?
            } else {
                return Err(format!("invalid numeric literal '{}'", raw));
            }
        }
        other => return Err(format!("unsupported SQL literal '{}'", other)),
    };
    Ok(Expr::Literal(json_val))
}

fn convert_unary(op: UnaryOperator, inner: &ast::Expr) -> Result<Expr, String> {
    let mapped = match op {
        UnaryOperator::Not | UnaryOperator::BangNot => UnaryOp::Not,
        UnaryOperator::Minus => UnaryOp::Neg,
        UnaryOperator::Plus => UnaryOp::Pos,
        other => return Err(format!("unsupported unary operator '{}'", other)),
    };
    Ok(Expr::Unary {
        op: mapped,
        expr: Box::new(convert_expr(inner)?),
    })
}

fn convert_binary(
    left: &ast::Expr,
    op: &BinaryOperator,
    right: &ast::Expr,
) -> Result<Expr, String> {
    let mapped = match op {
        BinaryOperator::Or => BinaryOp::Or,
        BinaryOperator::And => BinaryOp::And,
        BinaryOperator::Eq => BinaryOp::Eq,
        BinaryOperator::NotEq => BinaryOp::Ne,
        BinaryOperator::Lt => BinaryOp::Lt,
        BinaryOperator::LtEq => BinaryOp::Le,
        BinaryOperator::Gt => BinaryOp::Gt,
        BinaryOperator::GtEq => BinaryOp::Ge,
        BinaryOperator::PGRegexMatch => BinaryOp::TopicMatch,
        BinaryOperator::Plus => BinaryOp::Add,
        BinaryOperator::Minus => BinaryOp::Sub,
        BinaryOperator::Multiply => BinaryOp::Mul,
        BinaryOperator::Divide => BinaryOp::Div,
        BinaryOperator::Modulo => BinaryOp::Mod,
        other => return Err(format!("unsupported binary operator '{}'", other)),
    };
    Ok(Expr::Binary {
        left: Box::new(convert_expr(left)?),
        op: mapped,
        right: Box::new(convert_expr(right)?),
    })
}

fn convert_function(func: &ast::Function) -> Result<Expr, String> {
    let name = func.name.to_string().to_ascii_lowercase();
    let mut args = Vec::new();
    match &func.args {
        FunctionArguments::None => {}
        FunctionArguments::List(list) => {
            for arg in &list.args {
                match arg {
                    FunctionArg::Unnamed(FunctionArgExpr::Expr(e)) => args.push(convert_expr(e)?),
                    other => {
                        return Err(format!(
                            "unsupported function argument '{}' in '{}'",
                            other, name
                        ));
                    }
                }
            }
        }
        FunctionArguments::Subquery(_) => {
            return Err(format!("subquery argument not supported in '{}'", name));
        }
    }
    Ok(Expr::FunctionCall { name, args })
}

fn convert_case(
    operand: Option<&ast::Expr>,
    conditions: &[ast::CaseWhen],
    else_result: Option<&ast::Expr>,
) -> Result<Expr, String> {
    let op_expr = match operand {
        Some(e) => Some(Box::new(convert_expr(e)?)),
        None => None,
    };
    let mut when_clauses = Vec::with_capacity(conditions.len());
    for cw in conditions {
        when_clauses.push((convert_expr(&cw.condition)?, convert_expr(&cw.result)?));
    }
    let else_expr = match else_result {
        Some(e) => Some(Box::new(convert_expr(e)?)),
        None => None,
    };
    Ok(Expr::Case {
        operand: op_expr,
        when_clauses,
        else_expr,
    })
}

fn is_word(tok: &Token, expected_upper: &str) -> bool {
    matches!(
        tok,
        Token::Word(w) if w.quote_style.is_none() && w.value.eq_ignore_ascii_case(expected_upper)
    )
}

fn token_as_ident(tok: &Token) -> Result<String, String> {
    match tok {
        Token::Word(w) => Ok(w.value.clone()),
        Token::DoubleQuotedString(s) => Ok(s.clone()),
        other => Err(format!("expected identifier, found '{}'", other)),
    }
}

fn find_top_level_word(tokens: &[Token], start: usize, kw: &str) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(start) {
        match tok {
            Token::LParen | Token::LBracket => depth += 1,
            Token::RParen | Token::RBracket => depth = depth.saturating_sub(1),
            _ if depth == 0 && is_word(tok, kw) => return Some(idx),
            _ => {}
        }
    }
    None
}

fn find_matching_rparen(tokens: &[Token], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        match tok {
            Token::LParen => depth += 1,
            Token::RParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}
