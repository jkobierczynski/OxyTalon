//! Listing flows in the order of a column instead of by id.
//!
//! A [`FlowSort`] gives each flow a key, computed by SQLite: a number or
//! text (compared in lower case, the first [`KEY_TEXT`] characters), then
//! the id, so the order is total and a page can go on after a flow id. Rows
//! carry their key as text that compares the way the list is ordered
//! ([`crate::FlowSummary::sort_key`]), so a client that adds new flows to a
//! sorted list needs no rules of its own.

use std::net::IpAddr;

use oxytalon_model::Error;
use rusqlite::Connection;
use rusqlite::functions::{Context, FunctionFlags};
use rusqlite::types::{Value, ValueRef};

/// Characters of a text the order looks at.
const KEY_TEXT: usize = 512;

/// The columns flows can be listed by, besides headers (`Server`,
/// `resp:NAME`, `req:NAME`).
pub const FLOW_SORT_COLUMNS: &[&str] = &[
    "id",
    "method",
    "host",
    "path",
    "status",
    "length",
    "mime",
    "ext",
    "params",
    "title",
    "comment",
    "extracted",
    "time",
    "ms",
    "ttfb",
    "origin",
    "component",
    "person",
    "sent_by",
    "tab",
    "identity",
    "test",
    "job",
    "req_type",
    "req_length",
    "server",
    "location",
    "cookies",
    "ip",
    "tls",
    "version",
];

/// A column to list flows by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSort {
    /// The SQL of the key: never NULL. A flow without the value has the
    /// smallest key.
    expr: String,
}

impl FlowSort {
    /// The order named `name`: one of [`FLOW_SORT_COLUMNS`], or a header as
    /// `resp:NAME` or `req:NAME`. `None` for `id` and an empty name, the
    /// order flows are listed in anyway.
    pub fn parse(name: &str) -> Result<Option<Self>, Error> {
        let number = |sql: &str| format!("COALESCE({sql}, -1)");
        let text = |sql: &str| format!("lower(substr(COALESCE({sql}, ''), 1, {KEY_TEXT}))");
        let expr = match name.trim() {
            "" | "id" => return Ok(None),
            "method" => text("method"),
            "host" => text("host || ':' || printf('%05d', port)"),
            "path" => text(
                "path || CASE WHEN instr(target, '?') > 0 \
                 THEN substr(target, instr(target, '?')) ELSE '' END",
            ),
            // A failed exchange (`ERR`) comes after one without an answer.
            "status" => number("COALESCE(status, CASE WHEN error IS NOT NULL THEN 0 END)"),
            "length" => number("CASE WHEN has_response THEN resp_body_len END"),
            "mime" => text("resp_content_type"),
            "ext" => text("oxy_path_ext(path)"),
            "params" => number("oxy_query_params(target)"),
            "title" => text("title"),
            "comment" => text("comment"),
            "extracted" => text("extracts"),
            "time" => number("started_ms"),
            "ms" => number("duration_ms"),
            "ttfb" => number("ttfb_ms"),
            "origin" => text("origin"),
            "component" => text("COALESCE(component, CASE WHEN origin = 'proxy' THEN 'proxy' END)"),
            "person" => text(crate::people::person_sql!()),
            "sent_by" => text("sent_by"),
            "tab" => number("tab"),
            "identity" => text("identity"),
            "test" => text("test"),
            "job" => number("job_id"),
            "req_type" => text("req_content_type"),
            "req_length" => number("req_body_len"),
            "server" => text("oxy_head_value(resp_head, 'server')"),
            "location" => text("oxy_head_value(resp_head, 'location')"),
            "cookies" => text("oxy_head_cookies(resp_head)"),
            "ip" => text("oxy_ip_key(ip)"),
            "tls" => number("tls"),
            "version" => text("http_version"),
            header if header.contains(':') => {
                let names = crate::marks::check_header_names(&[header.to_string()])?;
                let (_, request, name) = &names[0];
                let head = if *request { "req_head" } else { "resp_head" };
                // A header name is a token, which can hold a quote.
                text(&format!(
                    "oxy_head_value({head}, '{}')",
                    name.replace('\'', "''")
                ))
            }
            other => {
                return Err(Error::invalid(format!(
                    "flows cannot be sorted by {other:?}: use {}, resp:HEADER or req:HEADER",
                    FLOW_SORT_COLUMNS.join(", ")
                )));
            }
        };
        Ok(Some(Self { expr }))
    }

    pub(crate) fn sql(&self) -> &str {
        &self.expr
    }
}

/// A key as text that compares as the key does among keys of one order.
pub(crate) fn key_text(v: Value) -> String {
    match v {
        Value::Integer(n) => format!("{:020}", i128::from(n) - i128::from(i64::MIN)),
        Value::Text(s) => s,
        _ => String::new(),
    }
}

/// Add the functions the keys use to a connection.
pub(crate) fn register(conn: &Connection) -> rusqlite::Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC;
    conn.create_scalar_function("oxy_head_value", 2, flags, |c| {
        let name = text(c, 1);
        Ok(head(c, 0).and_then(|h| crate::marks::header_values(h, name.unwrap_or_default())))
    })?;
    conn.create_scalar_function("oxy_head_cookies", 1, flags, |c| {
        Ok(head(c, 0).and_then(|h| crate::marks::listed_headers(h).2))
    })?;
    conn.create_scalar_function("oxy_path_ext", 1, flags, |c| {
        Ok(text(c, 0).map(|p| extension(p).to_string()))
    })?;
    conn.create_scalar_function("oxy_query_params", 1, flags, |c| {
        Ok(text(c, 0).map(query_params))
    })?;
    conn.create_scalar_function("oxy_ip_key", 1, flags, |c| Ok(text(c, 0).map(ip_key)))
}

fn text<'a>(c: &'a Context<'_>, i: usize) -> Option<&'a str> {
    match c.get_raw(i) {
        ValueRef::Text(t) => std::str::from_utf8(t).ok(),
        _ => None,
    }
}

fn head<'a>(c: &'a Context<'_>, i: usize) -> Option<&'a [u8]> {
    match c.get_raw(i) {
        ValueRef::Blob(b) | ValueRef::Text(b) => Some(b),
        _ => None,
    }
}

/// The file extension of a path, as History shows it.
fn extension(path: &str) -> &str {
    match path.rsplit('/').next().unwrap_or(path).rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && (1..=8).contains(&ext.len()) => ext,
        _ => "",
    }
}

/// How many query parameters a target has.
fn query_params(target: &str) -> i64 {
    let target = target.split('#').next().unwrap_or(target);
    target.split_once('?').map_or(0, |(_, q)| {
        q.split('&').filter(|p| !p.is_empty()).count() as i64
    })
}

/// An address as text that orders by its number: IPv4 before IPv6.
fn ip_key(ip: &str) -> String {
    match ip.parse() {
        Ok(IpAddr::V4(a)) => format!("4{:08x}", u32::from(a)),
        Ok(IpAddr::V6(a)) => format!("6{:032x}", u128::from(a)),
        Err(_) => ip.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_column_has_a_key_and_others_are_refused() {
        for c in FLOW_SORT_COLUMNS {
            let s = FlowSort::parse(c).unwrap();
            assert_eq!(s.is_none(), *c == "id", "{c}");
        }
        assert!(FlowSort::parse("").unwrap().is_none());
        assert!(FlowSort::parse("resp:Server").unwrap().is_some());
        // A quote is legal in a header name and stays inside its string.
        let s = FlowSort::parse("req:x'y").unwrap().unwrap();
        assert!(s.sql().contains("'x''y'"), "{}", s.sql());
        for bad in ["nope", "id; DROP TABLE flows", "req:a b", "foo:bar", "req:"] {
            assert!(FlowSort::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn number_keys_order_as_numbers() {
        let key = |n| key_text(Value::Integer(n));
        assert!(key(-1) < key(0) && key(9) < key(10) && key(10) < key(i64::MAX));
        assert!(key(i64::MIN) < key(-1));
    }

    #[test]
    fn derived_values() {
        assert_eq!(extension("/a/b.JS"), "JS");
        assert_eq!(extension("/.git"), "");
        assert_eq!(query_params("/a?x=1&&y#?z=2"), 2);
        assert!(ip_key("9.0.0.1") < ip_key("10.0.0.1"));
        assert!(ip_key("255.0.0.1") < ip_key("::1"));
    }
}
