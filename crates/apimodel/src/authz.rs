//! The authorization matrix's expected policy: which identity may call
//! which operation.
//!
//! A [`Policy`] is stored per API (by the engine, as a setting). It names
//! the identities (session profiles, plus the built-in `unauthenticated`)
//! with their roles, rules that grant operations to roles (selected by
//! operation key, tag, path glob or method), and marks (one operation, one
//! identity, allowed or not: what a person or a learn run decided).
//! [`Policy::expected`] answers for one cell, in this order: a mark, the
//! first rule that selects the operation, the operation's own `x-roles`,
//! then the description's security requirement. Anything none of them
//! settles is [`Expect::Unknown`]: the matrix then only flags the
//! "same resource" heuristic, at Low.

use serde::{Deserialize, Serialize};

use crate::{Api, Operation, Security};

/// The built-in identity with no credentials.
pub const UNAUTHENTICATED: &str = "unauthenticated";
/// In a rule's `allow`: everybody, `unauthenticated` included.
pub const PUBLIC: &str = "public";
/// In a rule's `allow`: every identity but `unauthenticated`.
pub const AUTHENTICATED: &str = "authenticated";

pub const MAX_IDENTITIES: usize = 32;
pub const MAX_ROLES: usize = 32;
pub const MAX_RULES: usize = 500;
pub const MAX_MARKS: usize = 20_000;
const MAX_NAME: usize = 64;
const MAX_SELECT: usize = 200;

/// The expected policy of one API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub identities: Vec<Identity>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub marks: Vec<Mark>,
}

/// An identity of the matrix: a session profile's name (or
/// `unauthenticated`) and the roles it holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// It may see every object (an administrator), so another identity's
    /// object served to it is not a broken object-level check.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all_objects: bool,
}

/// Grants the operations it selects to `allow`. Every given selector must
/// hold; a rule with none selects every operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Operation keys (`GET /pets/{petId}`) or operation ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operations: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// A glob over the path template; `*` matches anything.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    /// Upper-case methods.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Roles allowed, or `public`, or `authenticated`. Empty: nobody.
    #[serde(default)]
    pub allow: Vec<String>,
}

/// One cell decided: this identity may (or may not) call this operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mark {
    /// The operation key.
    pub operation: String,
    pub identity: String,
    pub allow: bool,
}

/// What a cell is expected to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Expect {
    Allow,
    Deny,
    Unknown,
}

impl Expect {
    pub fn as_str(self) -> &'static str {
        match self {
            Expect::Allow => "allow",
            Expect::Deny => "deny",
            Expect::Unknown => "unknown",
        }
    }
}

/// A cell's expectation and where it came from (`mark`, `rule 2`,
/// `x-roles`, `spec`, or `none`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Expected {
    pub expect: Expect,
    pub source: String,
}

impl Expected {
    fn new(expect: Expect, source: impl Into<String>) -> Self {
        Expected {
            expect,
            source: source.into(),
        }
    }
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= MAX_NAME
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
}

/// `*` matches any run of characters, `/` included.
pub fn glob(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut rest = text;
    for (i, part) in parts.iter().enumerate() {
        if i == 0 {
            let Some(r) = rest.strip_prefix(part) else {
                return false;
            };
            rest = r;
        } else if i == parts.len() - 1 {
            return rest.ends_with(part);
        } else {
            match rest.find(part) {
                Some(at) => rest = &rest[at + part.len()..],
                None => return false,
            }
        }
    }
    true
}

impl Rule {
    /// Whether the rule selects the operation.
    pub fn selects(&self, op: &Operation) -> bool {
        (self.operations.is_empty()
            || self.operations.iter().any(|k| {
                let k = k.trim();
                k == op.key || op.operation_id.as_deref() == Some(k)
            }))
            && (self.tags.is_empty() || self.tags.iter().any(|t| op.tags.contains(t)))
            && (self.path.is_empty() || glob(self.path.trim(), &op.path))
            && (self.methods.is_empty()
                || self
                    .methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(&op.method)))
    }
}

impl Policy {
    /// Whether nothing is in it.
    pub fn is_empty(&self) -> bool {
        self.identities.is_empty() && self.rules.is_empty() && self.marks.is_empty()
    }

    /// Check names and limits, and (with the model) that every mark
    /// names an operation of it. The first problem, by place.
    pub fn check(&self, api: Option<&Api>) -> Result<(), String> {
        if self.identities.len() > MAX_IDENTITIES {
            return Err(format!("at most {MAX_IDENTITIES} identities"));
        }
        if self.rules.len() > MAX_RULES {
            return Err(format!("at most {MAX_RULES} rules"));
        }
        if self.marks.len() > MAX_MARKS {
            return Err(format!("at most {MAX_MARKS} marks"));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, id) in self.identities.iter().enumerate() {
            if !valid_name(&id.name) {
                return Err(format!(
                    "identity {}: {:?} is not a name (letters, digits, - _ . @; at most {MAX_NAME})",
                    i + 1,
                    id.name
                ));
            }
            if !seen.insert(id.name.as_str()) {
                return Err(format!("identity {:?} is listed twice", id.name));
            }
            if id.roles.len() > MAX_ROLES {
                return Err(format!("identity {:?}: at most {MAX_ROLES} roles", id.name));
            }
            for r in &id.roles {
                if !valid_name(r) || r == PUBLIC || r == AUTHENTICATED {
                    return Err(format!("identity {:?}: {r:?} is not a role name", id.name));
                }
            }
            if id.name == UNAUTHENTICATED && (!id.roles.is_empty() || id.all_objects) {
                return Err(format!(
                    "{UNAUTHENTICATED} holds no roles and sees no objects"
                ));
            }
        }
        for (i, r) in self.rules.iter().enumerate() {
            let n = i + 1;
            if r.operations.len() + r.tags.len() + r.methods.len() > MAX_SELECT
                || r.allow.len() > MAX_ROLES
            {
                return Err(format!("rule {n}: too many entries"));
            }
            for a in &r.allow {
                if !valid_name(a) {
                    return Err(format!("rule {n}: {a:?} is not a role name"));
                }
            }
            for m in &r.methods {
                if m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphabetic()) {
                    return Err(format!("rule {n}: {m:?} is not a method"));
                }
            }
            if let Some(api) = api {
                for k in &r.operations {
                    let k = k.trim();
                    if !api
                        .operations
                        .iter()
                        .any(|o| o.key == k || o.operation_id.as_deref() == Some(k))
                    {
                        return Err(format!("rule {n}: no operation {k:?}"));
                    }
                }
            }
        }
        for (i, m) in self.marks.iter().enumerate() {
            if !valid_name(&m.identity) {
                return Err(format!(
                    "mark {}: {:?} is not an identity name",
                    i + 1,
                    m.identity
                ));
            }
            if let Some(api) = api
                && !api.operations.iter().any(|o| o.key == m.operation)
            {
                return Err(format!("mark {}: no operation {:?}", i + 1, m.operation));
            }
        }
        Ok(())
    }

    /// The identity's entry, when listed.
    pub fn identity(&self, name: &str) -> Option<&Identity> {
        self.identities.iter().find(|i| i.name == name)
    }

    /// Whether the identity may see every object.
    pub fn all_objects(&self, name: &str) -> bool {
        self.identity(name).is_some_and(|i| i.all_objects)
    }

    /// Whether an identity holding `roles` (None: not declared) passes an
    /// allow list.
    fn allows(allow: &[String], identity: &str, roles: Option<&[String]>) -> Expect {
        if allow.iter().any(|a| a == PUBLIC) {
            return Expect::Allow;
        }
        if identity == UNAUTHENTICATED {
            return Expect::Deny;
        }
        if allow.iter().any(|a| a == AUTHENTICATED) {
            return Expect::Allow;
        }
        match roles {
            Some(roles) if allow.iter().any(|a| roles.contains(a)) => Expect::Allow,
            Some(_) => Expect::Deny,
            // An identity whose roles nobody declared cannot be judged
            // against a role list (unless the list is empty: nobody).
            None if allow.is_empty() => Expect::Deny,
            None => Expect::Unknown,
        }
    }

    /// What `identity` calling `op` is expected to get.
    pub fn expected(&self, op: &Operation, identity: &str) -> Expected {
        if let Some(m) = self
            .marks
            .iter()
            .rev()
            .find(|m| m.operation == op.key && m.identity == identity)
        {
            let e = if m.allow { Expect::Allow } else { Expect::Deny };
            return Expected::new(e, "mark");
        }
        let roles = self.identity(identity).map(|i| i.roles.as_slice());
        if let Some((i, rule)) = self.rules.iter().enumerate().find(|(_, r)| r.selects(op)) {
            return Expected::new(
                Self::allows(&rule.allow, identity, roles),
                format!("rule {}", i + 1),
            );
        }
        if !op.roles.is_empty() {
            return Expected::new(Self::allows(&op.roles, identity, roles), "x-roles");
        }
        match &op.security {
            Security::Public => Expected::new(Expect::Allow, "spec"),
            Security::Required { .. } if identity == UNAUTHENTICATED => {
                Expected::new(Expect::Deny, "spec")
            }
            _ => Expected::new(Expect::Unknown, "none"),
        }
    }

    /// Set (or replace) the mark of one cell.
    pub fn mark(&mut self, operation: &str, identity: &str, allow: bool) {
        self.marks
            .retain(|m| !(m.operation == operation && m.identity == identity));
        self.marks.push(Mark {
            operation: operation.to_string(),
            identity: identity.to_string(),
            allow,
        });
    }

    /// Remove the mark of one cell; whether there was one.
    pub fn unmark(&mut self, operation: &str, identity: &str) -> bool {
        let before = self.marks.len();
        self.marks
            .retain(|m| !(m.operation == operation && m.identity == identity));
        self.marks.len() != before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OpKind, SchemeUse};

    fn op(key: &str, tags: &[&str], security: Security, roles: &[&str]) -> Operation {
        let (method, path) = key.split_once(' ').unwrap();
        Operation {
            key: key.into(),
            kind: OpKind::Http,
            method: method.into(),
            path: path.into(),
            operation_id: None,
            summary: None,
            tags: tags.iter().map(|t| t.to_string()).collect(),
            safe: method == "GET",
            deprecated: false,
            params: vec![],
            body: None,
            responses: vec![],
            security,
            roles: roles.iter().map(|t| t.to_string()).collect(),
        }
    }

    fn required() -> Security {
        Security::Required {
            alternatives: vec![vec![SchemeUse {
                scheme: "bearer".into(),
                scopes: vec![],
            }]],
        }
    }

    fn policy() -> Policy {
        serde_json::from_value(serde_json::json!({
            "identities": [
                {"name": "admin", "roles": ["admin", "user"], "all_objects": true},
                {"name": "alice", "roles": ["user"]},
                {"name": "unauthenticated"}
            ],
            "rules": [
                {"path": "/admin/*", "allow": ["admin"]},
                {"tags": ["public"], "allow": ["public"]},
                {"methods": ["DELETE"], "allow": []}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn marks_beat_rules_beat_roles_beat_the_spec() {
        let mut p = policy();
        let admin_op = op("GET /admin/users", &[], required(), &[]);
        assert_eq!(p.expected(&admin_op, "admin").expect, Expect::Allow);
        assert_eq!(p.expected(&admin_op, "alice").expect, Expect::Deny);
        assert_eq!(p.expected(&admin_op, "alice").source, "rule 1");
        assert_eq!(p.expected(&admin_op, UNAUTHENTICATED).expect, Expect::Deny);
        // An identity the policy does not list: unknown against roles.
        assert_eq!(p.expected(&admin_op, "bob").expect, Expect::Unknown);

        let open = op("GET /status", &["public"], required(), &[]);
        assert_eq!(p.expected(&open, UNAUTHENTICATED).expect, Expect::Allow);

        let del = op("DELETE /pets/{id}", &[], required(), &[]);
        assert_eq!(p.expected(&del, "admin").expect, Expect::Deny);
        assert_eq!(p.expected(&del, "bob").expect, Expect::Deny);

        let roles = op("GET /reports", &[], required(), &["admin"]);
        assert_eq!(p.expected(&roles, "alice").expect, Expect::Deny);
        assert_eq!(p.expected(&roles, "alice").source, "x-roles");
        assert_eq!(p.expected(&roles, "admin").expect, Expect::Allow);

        let pets = op("GET /pets", &[], required(), &[]);
        assert_eq!(p.expected(&pets, "alice").expect, Expect::Unknown);
        assert_eq!(p.expected(&pets, UNAUTHENTICATED).expect, Expect::Deny);
        assert_eq!(p.expected(&pets, UNAUTHENTICATED).source, "spec");
        let free = op("GET /free", &[], Security::Public, &[]);
        assert_eq!(p.expected(&free, UNAUTHENTICATED).expect, Expect::Allow);
        let unsaid = op("GET /x", &[], Security::Unspecified, &[]);
        assert_eq!(p.expected(&unsaid, UNAUTHENTICATED).expect, Expect::Unknown);

        p.mark("GET /admin/users", "alice", true);
        assert_eq!(p.expected(&admin_op, "alice").expect, Expect::Allow);
        assert_eq!(p.expected(&admin_op, "alice").source, "mark");
        p.mark("GET /admin/users", "alice", false);
        assert_eq!(p.marks.len(), 1);
        assert_eq!(p.expected(&admin_op, "alice").expect, Expect::Deny);
        assert!(p.unmark("GET /admin/users", "alice"));
        assert!(!p.unmark("GET /admin/users", "alice"));
        assert!(p.all_objects("admin") && !p.all_objects("alice"));
    }

    #[test]
    fn policies_are_checked() {
        let p = policy();
        assert!(p.check(None).is_ok());
        let bad = |v: serde_json::Value| {
            serde_json::from_value::<Policy>(v)
                .map_err(|e| e.to_string())
                .and_then(|p| p.check(None))
                .unwrap_err()
        };
        assert!(bad(serde_json::json!({"identities": [{"name": "a b"}]})).contains("not a name"));
        assert!(
            bad(serde_json::json!({"identities": [{"name": "a"}, {"name": "a"}]}))
                .contains("twice")
        );
        assert!(
            bad(serde_json::json!({"identities": [{"name": "unauthenticated", "roles": ["x"]}]}))
                .contains("no roles")
        );
        assert!(bad(serde_json::json!({"rules": [{"allow": ["no way"]}]})).contains("rule 1"));
        assert!(bad(serde_json::json!({"rules": [{"methods": ["G T"]}]})).contains("method"));
        assert!(bad(serde_json::json!({"oops": 1})).contains("unknown field"));
        let mut api = crate::Api {
            model_version: crate::MODEL_VERSION,
            kind: crate::ApiKind::Openapi,
            title: "t".into(),
            version: None,
            servers: vec![],
            operations: vec![],
            schemas: Default::default(),
            security_schemes: Default::default(),
            graphql: None,
            grpc: None,
        };
        api.operations
            .push(op("GET /pets", &[], Security::Unspecified, &[]));
        let mut q = Policy::default();
        q.mark("GET /nope", "alice", true);
        assert!(q.check(Some(&api)).unwrap_err().contains("no operation"));
        q.marks.clear();
        q.mark("GET /pets", "alice", true);
        assert!(q.check(Some(&api)).is_ok());
        assert!(glob("/admin/*", "/admin/a/b") && !glob("/admin/*", "/pets"));
    }
}
