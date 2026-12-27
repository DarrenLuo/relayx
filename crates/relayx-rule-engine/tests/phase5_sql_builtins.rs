//! Phase 5 tests for extended EMQX SQL built-in functions and nested `FOREACH ... DO ... INCASE`.

use relayx_rule_engine::{RuleEngine, RuleEvent};
use serde_json::{json, Value};

fn eval(sql: &str, payload: &Value) -> Vec<Value> {
    let ev = RuleEvent {
        topic: "factory/line1/telemetry".into(),
        payload: serde_json::to_vec(payload).expect("serialize payload"),
        qos: 1,
        retain: false,
        client_id: "gw-42".into(),
        username: Some("operator".into()),
    };
    RuleEngine::test_sql(sql, &ev).expect("SQL should parse and evaluate")
}

#[test]
fn test_sql_datetime_and_binary_builtins() {
    let payload = json!({
        "iso": "2024-03-01T12:30:45.250Z",
        "iso_tz": "2024-03-01T14:30:45+02:00",
        "raw": "Hi!",
        "bytes": [0xAB, 0xCD, 0xFF, 0xF6]
    });
    let sql = r#"
        SELECT
            date_to_unix_ts('second', payload.iso) AS ts_s,
            date_to_unix_ts('millisecond', payload.iso) AS ts_ms,
            date_to_unix_ts('second', payload.iso_tz) AS ts_tz_s,
            unix_ts_to_rfc3339(1709296245, 'second') AS rfc_s,
            unix_ts_to_rfc3339(1709296245250, 'millisecond') AS rfc_ms,
            bin2hex(payload.raw) AS hex_lo,
            bin2hexstr(payload.raw) AS hex_up,
            hex2bin('486921') AS raw_rt,
            subbits(payload.bytes, 1, 8) AS b0,
            subbits(payload.bytes, 9, 8) AS b1,
            subbits(payload.bytes, 1, 16) AS u16_be,
            subbits(payload.bytes, 17, 16, 'integer', 'signed', 'big') AS i16_signed,
            subbits(payload.bytes, 1, 16, 'integer', 'unsigned', 'little') AS u16_le,
            subbits(payload.bytes, 1, 12, 'bits') AS nibbles
        FROM "factory/#"
    "#;
    let rows = eval(sql, &payload);
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r["ts_s"], 1_709_296_245);
    assert_eq!(r["ts_ms"], 1_709_296_245_250i64);
    assert_eq!(r["ts_tz_s"], 1_709_296_245);
    assert_eq!(r["rfc_s"], "2024-03-01T12:30:45Z");
    assert_eq!(r["rfc_ms"], "2024-03-01T12:30:45.250Z");
    assert_eq!(r["hex_lo"], "486921");
    assert_eq!(r["hex_up"], "486921");
    assert_eq!(r["raw_rt"], "Hi!");
    assert_eq!(r["b0"], 0xAB);
    assert_eq!(r["b1"], 0xCD);
    assert_eq!(r["u16_be"], 0xABCD);
    assert_eq!(r["i16_signed"], -10); // 0xFFF6 = -10 in two's complement i16
    assert_eq!(r["u16_le"], 0xCDAB);
    assert_eq!(r["nibbles"], "abc0");
}

#[test]
fn test_sql_string_regex_and_url_builtins() {
    let payload = json!({
        "msg": "sensor-007: temp=42.5C",
        "tags": ["alpha", "beta", "gamma"],
        "url_seg": "tenant/a b+c"
    });
    let sql = r#"
        SELECT
            join(',', payload.tags) AS joined,
            regex_match(payload.msg, '^sensor-[0-9]+:') AS re_ok,
            regex_match(payload.msg, '^device-[0-9]+:') AS re_no,
            regex_extract(payload.msg, '[0-9]+\.[0-9]+') AS extracted_num,
            regex_replace(payload.msg, '[0-9]+', 'X') AS redacted,
            contains(payload.msg, 'temp=') AS has_temp,
            contains(payload.tags, 'beta') AS has_beta,
            starts_with(payload.msg, 'sensor-') AS sw,
            ends_with(payload.msg, 'C') AS ew,
            find(payload.msg, 'temp') AS pos,
            reverse('emqx') AS rev_s,
            reverse(payload.tags) AS rev_a,
            pad('42', 5, '0', 'leading') AS padded,
            sprintf('dev=%s val=%d', 'gw1', 99) AS fmt,
            url_decode(url_encode(payload.url_seg)) AS url_rt
        FROM "factory/#"
    "#;
    let rows = eval(sql, &payload);
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r["joined"], "alpha,beta,gamma");
    assert_eq!(r["re_ok"], true);
    assert_eq!(r["re_no"], false);
    assert_eq!(r["extracted_num"], "42.5");
    assert_eq!(r["redacted"], "sensor-X: temp=X.XC");
    assert_eq!(r["has_temp"], true);
    assert_eq!(r["has_beta"], true);
    assert_eq!(r["sw"], true);
    assert_eq!(r["ew"], true);
    assert_eq!(r["pos"], 12);
    assert_eq!(r["rev_s"], "xqme");
    assert_eq!(r["rev_a"], json!(["gamma", "beta", "alpha"]));
    assert_eq!(r["padded"], "00042");
    assert_eq!(r["fmt"], "dev=gw1 val=99");
    assert_eq!(r["url_rt"], "tenant/a b+c");
}

#[test]
fn test_sql_map_jsonpath_math_and_array_builtins() {
    let payload = json!({
        "meta": {"site": "dc1", "rack": 4},
        "nested": {"items": [{"v": 10}, {"v": 20}, {"v": 30}]},
        "nums": [3, 1, 3, 2, 1],
        "matrix": [[1, 2], [3, 4]]
    });
    let sql = r#"
        SELECT
            map_get('site', payload.meta) AS site,
            map_get('missing', payload.meta, 'fallback') AS fb,
            map_put('env', 'prod', payload.meta) AS updated_map,
            map_remove('rack', payload.meta) AS trimmed_map,
            length(map_keys(payload.meta)) AS k_count,
            length(map_values(payload.meta)) AS v_count,
            json_path(payload, '$.nested.items[1].v') AS jp_single,
            json_path(payload, '$.nested.items[*].v') AS jp_wild,
            coalesce(payload.missing, null, payload.meta.site) AS coal,
            nth(2, payload.nums) AS second_num,
            round(12.3456, 2) AS rounded2,
            floor(3.9) AS fl,
            ceil(3.1) AS cl,
            abs(-7.5) AS ab,
            pow(2, 10) AS p10,
            sqrt(81) AS sq,
            log10(1000) AS l10,
            min(5, 2, 9) AS mn,
            max(payload.nums) AS mx,
            clamp(150, 0, 100) AS clmp,
            array_distinct(payload.nums) AS uniq,
            array_slice(payload.nums, 1, 3) AS sl,
            array_flatten(payload.matrix) AS flat,
            array_concat(payload.matrix[0], payload.matrix[1]) AS cat
        FROM "factory/#"
    "#;
    let rows = eval(sql, &payload);
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r["site"], "dc1");
    assert_eq!(r["fb"], "fallback");
    assert_eq!(r["updated_map"]["env"], "prod");
    assert!(r["trimmed_map"].get("rack").is_none());
    assert_eq!(r["k_count"], 2);
    assert_eq!(r["v_count"], 2);
    assert_eq!(r["jp_single"], 20);
    assert_eq!(r["jp_wild"], json!([10, 20, 30]));
    assert_eq!(r["coal"], "dc1");
    assert_eq!(r["second_num"], 1);
    assert_eq!(r["rounded2"], 12.35);
    assert_eq!(r["fl"], 3);
    assert_eq!(r["cl"], 4);
    assert_eq!(r["ab"], 7.5);
    assert_eq!(r["p10"], 1024.0);
    assert_eq!(r["sq"], 9.0);
    assert_eq!(r["l10"], 3.0);
    assert_eq!(r["mn"], 2);
    assert_eq!(r["mx"], 3);
    assert_eq!(r["clmp"], 100.0);
    assert_eq!(r["uniq"], json!([3, 1, 2]));
    assert_eq!(r["sl"], json!([1, 3, 2]));
    assert_eq!(r["flat"], json!([1, 2, 3, 4]));
    assert_eq!(r["cat"], json!([1, 2, 3, 4]));
}

#[test]
fn test_nested_foreach_do_incase_multi_level() {
    let payload = json!({
        "groups": [
            {
                "name": "g_active",
                "active": true,
                "sensors": [
                    {"id": "s1", "val": 5},
                    {"id": "s2", "val": 25},
                    {"id": "s3", "val": 40}
                ]
            },
            {
                "name": "g_inactive",
                "active": false,
                "sensors": [
                    {"id": "s4", "val": 99}
                ]
            }
        ]
    });

    // Style 1: pre-DO INCASE on outer FOREACH + inner FOREACH with INCASE.
    let sql1 = r#"
        FOREACH payload.groups AS g INCASE g.active = true
        DO FOREACH g.sensors AS s
            DO g.name AS grp, s.id AS sid, s.val * 2 AS doubled, clientid
            INCASE s.val > 10
        FROM "factory/+/telemetry"
        WHERE qos >= 1
    "#;
    let out1 = eval(sql1, &payload);
    assert_eq!(out1.len(), 2);
    assert_eq!(
        out1[0],
        json!({"grp": "g_active", "sid": "s2", "doubled": 50, "clientid": "gw-42"})
    );
    assert_eq!(
        out1[1],
        json!({"grp": "g_active", "sid": "s3", "doubled": 80, "clientid": "gw-42"})
    );

    // Style 2: parenthesized inner FOREACH with trailing outer INCASE.
    let sql2 = r#"
        FOREACH payload.groups AS g
        DO (
            FOREACH g.sensors AS s
            DO g.name AS grp, s.id AS sid, s.val AS val
            INCASE s.val >= 25
        )
        INCASE g.active = true
        FROM "factory/#"
    "#;
    let out2 = eval(sql2, &payload);
    assert_eq!(out2.len(), 2);
    assert_eq!(out2[0]["sid"], "s2");
    assert_eq!(out2[1]["sid"], "s3");
}

#[test]
fn test_sql_regex_bounds_and_nested_foreach_cap() {
    // 1. Oversized regex pattern (> 2048 bytes) rejected cleanly without panic/OOM
    let huge_pat = "a".repeat(3000);
    let sql_pat = format!(
        "SELECT regex_match(payload.txt, '{huge_pat}') AS m, regex_extract(payload.txt, '{huge_pat}') AS e FROM \"factory/#\""
    );
    let out_pat = eval(&sql_pat, &json!({"txt": "aaa"}));
    assert_eq!(out_pat[0]["m"], false);
    assert_eq!(out_pat[0]["e"], Value::Null);

    // 2. regex_replace expansion exceeding 1 MiB cap returns null instead of OOM
    let payload_rep = json!({
        "txt": "x".repeat(2048),
        "rep": "y".repeat(2048),
    });
    let out_rep = eval(
        r#"SELECT regex_replace(payload.txt, '', payload.rep) AS expanded FROM "factory/#""#,
        &payload_rep,
    );
    assert_eq!(out_rep[0]["expanded"], Value::Null);

    // 3. Nested FOREACH cumulative fanout capped cleanly at 10_000 rows
    let inner: Vec<i32> = (0..150).collect();
    let outer: Vec<Value> = (0..150).map(|i| json!({"g": i, "items": inner})).collect();
    let out_fanout = eval(
        r#"FOREACH payload.groups AS g DO FOREACH g.items AS x DO g.g AS gid, x AS val FROM "factory/#""#,
        &json!({"groups": outer}),
    );
    assert_eq!(out_fanout.len(), 10_000);
}
