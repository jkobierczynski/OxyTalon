//! Built-in workflows: a static catalogue of ready-made starter workflows a
//! tester can run by name or copy into their own saved set to edit. Like the
//! match-and-replace presets, a built-in has no write path of its own: it is
//! a [`Workflow`] the engine runs or a client copies, and once copied it is
//! an ordinary saved workflow.
//!
//! Each entry is the workflow's JSON, so the catalogue is exactly what a
//! person would write by hand, and a crate test checks that every one
//! compiles. Findings a built-in raises are named `workflow/<name>/<check>`
//! like any other.

use crate::Workflow;

/// A marker host used by the active probes (CORS, host-header): it is never
/// resolved or reached — the workflows only look for it echoed back.
pub const MARKER_HOST: &str = "oxytalon-probe.example";

/// One built-in, with where a client files it.
#[derive(Debug, Clone, Copy)]
pub struct Builtin {
    /// The workflow's `name` (also the catalogue id).
    pub name: &'static str,
    /// `passive` (a candidate passive hook, never sends) or `active` (run on
    /// a flow; sends a few requests).
    pub kind: Kind,
    /// The workflow definition, as JSON.
    pub json: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Never sends; eligible as a passive hook or a payload processor.
    Passive,
    /// Runs on a flow and sends a few requests.
    Active,
    /// Chains OxyTalon's tools as job steps (the built-in playbooks): run
    /// on a seed URL or an API model.
    Playbook,
    /// Runs a recon command on the daemon host (a `console` step), filled from
    /// a flow. Sends no HTTP. Gated by the console/shell switch, never agents.
    Console,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Passive => "passive",
            Kind::Active => "active",
            Kind::Playbook => "playbook",
            Kind::Console => "console",
        }
    }
}

impl Builtin {
    /// Parse and check the definition.
    pub fn workflow(&self) -> Workflow {
        Workflow::from_json(self.json.as_bytes())
            .unwrap_or_else(|e| panic!("built-in workflow {}: {}", self.name, e.message))
    }
}

/// The catalogue, in the order clients show it: the passive hooks first,
/// then the active probes, then the playbooks.
pub fn builtins() -> &'static [Builtin] {
    BUILTINS
}

/// Look a built-in up by name.
pub fn builtin(name: &str) -> Option<&'static Builtin> {
    BUILTINS.iter().find(|b| b.name == name)
}

const BUILTINS: &[Builtin] = &[
    Builtin {
        name: "error-stack-trace",
        kind: Kind::Passive,
        json: ERROR_STACK_TRACE,
    },
    Builtin {
        name: "internal-ip-leak",
        kind: Kind::Passive,
        json: INTERNAL_IP_LEAK,
    },
    Builtin {
        name: "tech-version-disclosure",
        kind: Kind::Passive,
        json: TECH_VERSION_DISCLOSURE,
    },
    Builtin {
        name: "secret-in-response",
        kind: Kind::Passive,
        json: SECRET_IN_RESPONSE,
    },
    Builtin {
        name: "missing-security-headers",
        kind: Kind::Passive,
        json: MISSING_SECURITY_HEADERS,
    },
    Builtin {
        name: "insecure-cookie",
        kind: Kind::Passive,
        json: INSECURE_COOKIE,
    },
    Builtin {
        name: "cacheable-sensitive",
        kind: Kind::Passive,
        json: CACHEABLE_SENSITIVE,
    },
    Builtin {
        name: "directory-listing",
        kind: Kind::Passive,
        json: DIRECTORY_LISTING,
    },
    Builtin {
        name: "csp-unsafe",
        kind: Kind::Passive,
        json: CSP_UNSAFE,
    },
    Builtin {
        name: "graphql-introspection",
        kind: Kind::Passive,
        json: GRAPHQL_INTROSPECTION,
    },
    Builtin {
        name: "server-error-5xx",
        kind: Kind::Passive,
        json: SERVER_ERROR_5XX,
    },
    Builtin {
        name: "open-redirect-reflected",
        kind: Kind::Passive,
        json: OPEN_REDIRECT_REFLECTED,
    },
    Builtin {
        name: "basic-auth-cleartext",
        kind: Kind::Passive,
        json: BASIC_AUTH_CLEARTEXT,
    },
    Builtin {
        name: "inspect-jwt",
        kind: Kind::Passive,
        json: INSPECT_JWT,
    },
    Builtin {
        name: "verb-tampering",
        kind: Kind::Active,
        json: VERB_TAMPERING,
    },
    Builtin {
        name: "debug-params",
        kind: Kind::Active,
        json: DEBUG_PARAMS,
    },
    Builtin {
        name: "cors-origin-reflection",
        kind: Kind::Active,
        json: CORS_ORIGIN_REFLECTION,
    },
    Builtin {
        name: "forwarded-host-spoof",
        kind: Kind::Active,
        json: FORWARDED_HOST_SPOOF,
    },
    Builtin {
        name: "jwt-none",
        kind: Kind::Active,
        json: JWT_NONE,
    },
    Builtin {
        name: "forbidden-bypass",
        kind: Kind::Active,
        json: FORBIDDEN_BYPASS,
    },
    Builtin {
        name: "idor-id-swap",
        kind: Kind::Active,
        json: IDOR_ID_SWAP,
    },
    Builtin {
        name: "test-authorization",
        kind: Kind::Active,
        json: TEST_AUTHORIZATION,
    },
    Builtin {
        name: "trace-method",
        kind: Kind::Active,
        json: TRACE_METHOD,
    },
    Builtin {
        name: "sensitive-files",
        kind: Kind::Active,
        json: SENSITIVE_FILES,
    },
    Builtin {
        name: "backup-file-probe",
        kind: Kind::Active,
        json: BACKUP_FILE_PROBE,
    },
    Builtin {
        name: "reflected-value",
        kind: Kind::Active,
        json: REFLECTED_VALUE,
    },
    Builtin {
        name: "options-allow",
        kind: Kind::Active,
        json: OPTIONS_ALLOW,
    },
    Builtin {
        name: "security-txt",
        kind: Kind::Active,
        json: SECURITY_TXT,
    },
    Builtin {
        name: "dns-lookup",
        kind: Kind::Console,
        json: CONSOLE_DNS_LOOKUP,
    },
    Builtin {
        name: "dns-mx",
        kind: Kind::Console,
        json: CONSOLE_DNS_MX,
    },
    Builtin {
        name: "dns-txt",
        kind: Kind::Console,
        json: CONSOLE_DNS_TXT,
    },
    Builtin {
        name: "dns-ns",
        kind: Kind::Console,
        json: CONSOLE_DNS_NS,
    },
    Builtin {
        name: "ping-host",
        kind: Kind::Console,
        json: CONSOLE_PING,
    },
    Builtin {
        name: "traceroute",
        kind: Kind::Console,
        json: CONSOLE_TRACEROUTE,
    },
    Builtin {
        name: "http-headers",
        kind: Kind::Console,
        json: CONSOLE_HTTP_HEADERS,
    },
    Builtin {
        name: "http-fetch",
        kind: Kind::Console,
        json: CONSOLE_HTTP_FETCH,
    },
    Builtin {
        name: "tls-handshake",
        kind: Kind::Console,
        json: CONSOLE_TLS_HANDSHAKE,
    },
    Builtin {
        name: "http-timing",
        kind: Kind::Console,
        json: CONSOLE_HTTP_TIMING,
    },
    Builtin {
        name: "new-target-sweep",
        kind: Kind::Playbook,
        json: NEW_TARGET_SWEEP,
    },
    Builtin {
        name: "api-assessment",
        kind: Kind::Playbook,
        json: API_ASSESSMENT,
    },
    Builtin {
        name: "multi-role-access",
        kind: Kind::Playbook,
        json: MULTI_ROLE_ACCESS,
    },
    Builtin {
        name: "infrastructure-sweep",
        kind: Kind::Playbook,
        json: INFRASTRUCTURE_SWEEP,
    },
];

/// The ids of the built-in playbooks, in catalogue order.
pub const PLAYBOOKS: &[&str] = &[
    "new-target-sweep",
    "api-assessment",
    "multi-role-access",
    "infrastructure-sweep",
];

// --- Passive hooks (never send) -----------------------------------------

const ERROR_STACK_TRACE: &str = r#"{
  "name": "error-stack-trace",
  "description": "Flag responses that leak a stack trace, an uncaught exception or a database error. Run it as a passive hook to watch all traffic, or on one flow.",
  "max_sends": 0,
  "steps": [
    {"op": "branch", "when": {"var": "response", "exists": false}, "then": "end"},
    {"op": "finding",
     "if": {"var": "response.body", "matches": "(?i)(stack trace|traceback \\(most recent call last\\)|at [\\w.$]+\\([\\w.]+\\.java:\\d+\\)|System\\.\\w+Exception|org\\.springframework|java\\.lang\\.[\\w.]+Exception|Microsoft OLE DB|ORA-\\d{5}|SQLSTATE\\[|PG::\\w+Error|You have an error in your SQL syntax|Warning: \\w+\\(\\) \\[|Fatal error:|Notice: Undefined|Undefined index:|<b>Warning</b>:)"},
     "check": "stack-trace", "title": "Error or stack trace in the response at {{request.path}}",
     "severity": "medium", "confidence": "high",
     "detail": "The response body contains a stack trace, an uncaught exception or a database error, which can disclose source paths, SQL and internals.",
     "evidence": "{{response.body}}"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const INTERNAL_IP_LEAK: &str = r#"{
  "name": "internal-ip-leak",
  "description": "Flag private (RFC 1918) IP addresses or internal hostnames leaked in a response. Useful as a passive hook.",
  "max_sends": 0,
  "steps": [
    {"op": "branch", "when": {"var": "response", "exists": false}, "then": "end"},
    {"op": "finding",
     "if": {"var": "response", "matches": "(?i)(\\b10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b|\\b192\\.168\\.\\d{1,3}\\.\\d{1,3}\\b|\\b172\\.(1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}\\b|\\b127\\.0\\.0\\.1\\b|\\.internal\\b|\\.local\\b|\\.corp\\b|\\.intranet\\b)"},
     "check": "internal-host", "title": "Internal address or hostname in the response at {{request.path}}",
     "severity": "info", "confidence": "low",
     "detail": "The response exposes a private IP range or an internal hostname. Review whether it reveals infrastructure.",
     "evidence": "{{response}}"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const TECH_VERSION_DISCLOSURE: &str = r#"{
  "name": "tech-version-disclosure",
  "description": "Flag server and framework version banners (Server, X-Powered-By, X-AspNet-Version, X-Generator). Useful as a passive hook.",
  "max_sends": 0,
  "steps": [
    {"op": "branch", "when": {"var": "response", "exists": false}, "then": "end"},
    {"op": "extract", "from": "response", "regex": "(?im)^(?:Server|X-Powered-By|X-AspNet-Version|X-AspNetMvc-Version|X-Generator|X-Runtime): *(.+)$", "group": 1, "part": "head", "into": "banner"},
    {"op": "branch", "when": {"var": "banner", "exists": false}, "then": "end"},
    {"op": "finding",
     "if": {"var": "banner", "matches": "\\d"},
     "check": "version-banner", "title": "Technology version disclosed at {{request.path}}",
     "severity": "info", "confidence": "high",
     "detail": "A response header discloses the server or framework version, which helps an attacker target known vulnerabilities.",
     "evidence": "{{banner}}"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const SECRET_IN_RESPONSE: &str = r#"{
  "name": "secret-in-response",
  "description": "Flag likely secrets in a response body: cloud keys, API tokens, private keys and hard-coded Authorization values. Useful as a passive hook. Evidence is redacted when stored.",
  "max_sends": 0,
  "steps": [
    {"op": "branch", "when": {"var": "response", "exists": false}, "then": "end"},
    {"op": "finding",
     "if": {"var": "response.body", "matches": "(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----|AIza[0-9A-Za-z_-]{35}|eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+)"},
     "check": "secret", "title": "Possible secret in the response at {{request.path}}",
     "severity": "high", "confidence": "low",
     "detail": "The response body contains a value that looks like a cloud key, API token, private key or JSON Web Token. Confirm whether it is a real secret.",
     "evidence": "{{response.body}}"},
    {"id": "end", "op": "stop"}
  ]
}"#;

// --- Active probes (run on a flow; send a few requests) ------------------

const VERB_TAMPERING: &str = r#"{
  "name": "verb-tampering",
  "description": "Replay a GET request with other HTTP methods (POST, PUT, DELETE, PATCH) to find endpoints that do not restrict the verb. Run it on a flow.",
  "max_sends": 4,
  "policy": {"methods": ["GET", "POST", "PUT", "DELETE", "PATCH"]},
  "connections": [{"from": {"step": "attack", "port": "value"}, "to": {"step": "send", "port": "request"}}],
  "steps": [
    {"op": "branch", "when": {"var": "request.method", "equals": "GET", "ignore_case": true}, "then": "loop"},
    {"op": "log", "message": "verb-tampering only rewrites GET requests; this one is {{request.method}}", "next": "end"},
    {"id": "loop", "op": "each", "items": ["POST", "PUT", "DELETE", "PATCH"], "var": "verb", "done": "end"},
    {"id": "attack", "op": "replace", "input": "{{request}}", "regex": "^GET ", "with": "{{verb}} ", "into": "attack"},
    {"id": "send", "op": "send", "request": "", "into": "reply"},
    {"op": "finding",
     "if": {"var": "reply.status", "less_than": 400},
     "check": "verb-accepted", "title": "{{verb}} accepted at {{request.path}} ({{reply.status}})",
     "severity": "medium", "confidence": "low", "flow": "reply", "param": "{{verb}}",
     "detail": "The endpoint answered a {{verb}} request that was sent in place of GET. Review whether the method should be allowed."},
    {"op": "set", "var": "_", "value": "", "next": "loop"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const DEBUG_PARAMS: &str = r#"{
  "name": "debug-params",
  "description": "Append common debug parameters (debug=1, debug=true, test=1) to the query and flag a response that then leaks debug output. Run it on a flow.",
  "max_sends": 3,
  "policy": {"methods": ["GET", "HEAD", "OPTIONS", "POST"]},
  "connections": [{"from": {"step": "attack", "port": "value"}, "to": {"step": "send", "port": "request"}}],
  "steps": [
    {"op": "extract", "from": "request", "regex": "^(\\S+) (\\S+) (\\S+)\\r?\\n", "group": 2, "part": "head", "into": "tgt"},
    {"op": "branch", "when": {"var": "tgt", "exists": false}, "then": "end"},
    {"op": "branch", "when": {"var": "tgt", "contains": "?"}, "then": "q", "else": "noq"},
    {"id": "noq", "op": "set", "var": "join", "value": "?", "next": "loop"},
    {"id": "q", "op": "set", "var": "join", "value": "&"},
    {"id": "loop", "op": "each", "items": ["debug=1", "debug=true", "test=1"], "var": "p", "done": "end"},
    {"id": "attack", "op": "replace", "input": "{{request}}", "regex": "^(\\S+) \\S+", "with": "$1 {{tgt}}{{join}}{{p}}", "into": "attack"},
    {"id": "send", "op": "send", "request": "", "into": "reply"},
    {"op": "finding",
     "if": {"all": [{"var": "reply.status", "equals": "200"}, {"var": "reply.body", "matches": "(?i)(debug|traceback|var_dump|print_r\\(|stack trace|SQL|query:|\\bverbose\\b)"}]},
     "check": "debug-output", "title": "Debug output exposed by {{p}} at {{request.path}}",
     "severity": "medium", "confidence": "low", "flow": "reply", "param": "{{p}}",
     "detail": "Appending {{p}} changed the response to include debug-looking content. Review whether a debug mode is reachable."},
    {"op": "set", "var": "_", "value": "", "next": "loop"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const CORS_ORIGIN_REFLECTION: &str = r#"{
  "name": "cors-origin-reflection",
  "description": "Send the request with an attacker Origin header and flag a CORS policy that reflects it (especially with credentials). Run it on a flow.",
  "max_sends": 1,
  "policy": {"methods": ["GET", "HEAD", "OPTIONS", "POST"]},
  "connections": [
    {"from": {"step": "clean", "port": "value"}, "to": {"step": "attack", "port": "input"}},
    {"from": {"step": "attack", "port": "value"}, "to": {"step": "send", "port": "request"}}
  ],
  "steps": [
    {"id": "clean", "op": "replace", "input": "{{request}}", "regex": "(?i)\\r\\nOrigin: [^\\r\\n]*", "with": "", "into": "clean"},
    {"id": "attack", "op": "replace", "input": "", "regex": "\\r\\n\\r\\n", "with": "\r\nOrigin: https://oxytalon-probe.example\r\n\r\n", "into": "attack"},
    {"id": "send", "op": "send", "request": "", "into": "reply"},
    {"op": "extract", "from": "reply", "header": "access-control-allow-origin", "into": "acao"},
    {"op": "branch", "when": {"var": "acao", "exists": false}, "then": "end"},
    {"op": "extract", "from": "reply", "header": "access-control-allow-credentials", "into": "acac"},
    {"op": "finding",
     "if": {"all": [{"var": "acao", "equals": "https://oxytalon-probe.example"}, {"var": "acac", "equals": "true", "ignore_case": true}]},
     "check": "cors-reflect-credentials", "title": "CORS reflects any Origin with credentials at {{request.path}}",
     "severity": "high", "confidence": "high", "flow": "reply", "param": "Origin",
     "detail": "The response reflected the attacker Origin in Access-Control-Allow-Origin and allows credentials, so another site can read authenticated responses.",
     "evidence": "{{acao}}"},
    {"op": "finding",
     "if": {"all": [{"var": "acao", "equals": "https://oxytalon-probe.example"}, {"not": {"var": "acac", "equals": "true", "ignore_case": true}}]},
     "check": "cors-reflect", "title": "CORS reflects any Origin at {{request.path}}",
     "severity": "medium", "confidence": "high", "flow": "reply", "param": "Origin",
     "detail": "The response reflected the attacker Origin in Access-Control-Allow-Origin. Review the trust this grants cross-origin callers.",
     "evidence": "{{acao}}"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const FORWARDED_HOST_SPOOF: &str = r#"{
  "name": "forwarded-host-spoof",
  "description": "Send the request with an attacker X-Forwarded-Host header and flag the value echoed into a redirect or the body (host-header injection, cache or password-reset poisoning). Run it on a flow.",
  "max_sends": 1,
  "policy": {"methods": ["GET", "HEAD", "OPTIONS", "POST"]},
  "connections": [
    {"from": {"step": "clean", "port": "value"}, "to": {"step": "attack", "port": "input"}},
    {"from": {"step": "attack", "port": "value"}, "to": {"step": "send", "port": "request"}}
  ],
  "steps": [
    {"id": "clean", "op": "replace", "input": "{{request}}", "regex": "(?i)\\r\\nX-Forwarded-Host: [^\\r\\n]*", "with": "", "into": "clean"},
    {"id": "attack", "op": "replace", "input": "", "regex": "\\r\\n\\r\\n", "with": "\r\nX-Forwarded-Host: oxytalon-probe.example\r\n\r\n", "into": "attack"},
    {"id": "send", "op": "send", "request": "", "into": "reply"},
    {"op": "finding",
     "if": {"any": [{"var": "reply.header.location", "contains": "oxytalon-probe.example"}, {"var": "reply.body", "contains": "oxytalon-probe.example"}]},
     "check": "forwarded-host", "title": "X-Forwarded-Host reflected at {{request.path}}",
     "severity": "medium", "confidence": "high", "flow": "reply", "param": "X-Forwarded-Host",
     "detail": "The attacker X-Forwarded-Host value appeared in a redirect Location or the response body. This can enable cache poisoning or password-reset link poisoning.",
     "evidence": "oxytalon-probe.example"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const JWT_NONE: &str = r#"{
  "name": "jwt-none",
  "description": "Take the bearer JWT from the request, forge an unsigned (alg:none) token with the same claims, replay, and flag if it is accepted. Run it on a flow that sends a JWT.",
  "max_sends": 1,
  "policy": {"methods": ["GET", "HEAD", "OPTIONS", "POST"]},
  "connections": [{"from": {"step": "attack", "port": "value"}, "to": {"step": "send", "port": "request"}}],
  "steps": [
    {"op": "extract", "from": "request", "header": "authorization", "regex": "(?i)Bearer +[A-Za-z0-9_-]+\\.([A-Za-z0-9_-]+)\\.", "group": 1, "into": "claims"},
    {"op": "branch", "when": {"var": "claims", "exists": false}, "then": "end"},
    {"op": "codec", "input": "{\"alg\":\"none\",\"typ\":\"JWT\"}", "ops": ["base64url encode"], "into": "head64"},
    {"op": "replace", "input": "{{head64}}", "regex": "=+$", "with": "", "into": "head64"},
    {"op": "set", "var": "forged", "value": "{{head64}}.{{claims}}."},
    {"id": "attack", "op": "replace", "input": "{{request}}", "regex": "(?i)(Bearer +)[A-Za-z0-9_.-]+", "with": "${1}{{forged}}", "into": "attack"},
    {"id": "send", "op": "send", "request": "", "into": "reply"},
    {"op": "finding",
     "if": {"var": "reply.status", "less_than": 400},
     "check": "jwt-none-accepted", "title": "Unsigned JWT (alg:none) accepted at {{request.path}} ({{reply.status}})",
     "severity": "high", "confidence": "high", "flow": "reply", "param": "Authorization",
     "detail": "The endpoint accepted a token whose signature was stripped and whose header set alg to none. The server does not verify the JWT signature.",
     "evidence": "{{forged}}"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const FORBIDDEN_BYPASS: &str = r#"{
  "name": "forbidden-bypass",
  "description": "When a request was answered 401 or 403, retry path-normalisation variants (trailing slash, /., %2e, double slash) to find an access-control bypass. Run it on a forbidden flow.",
  "max_sends": 6,
  "policy": {"methods": ["GET", "HEAD", "OPTIONS", "POST"]},
  "connections": [{"from": {"step": "attack", "port": "value"}, "to": {"step": "send", "port": "request"}}],
  "steps": [
    {"op": "branch", "when": {"var": "response.status", "in": ["401", "403"]}, "then": "path", "else": "warn"},
    {"id": "warn", "op": "log", "message": "forbidden-bypass expects a 401/403 flow; this one is {{response.status}}", "next": "end"},
    {"id": "path", "op": "extract", "from": "request", "regex": "^\\S+ (\\S+?)(\\?\\S*)? \\S+\\r?\\n", "group": 1, "part": "head", "into": "path"},
    {"op": "branch", "when": {"var": "path", "exists": false}, "then": "nopath"},
    {"op": "extract", "from": "request", "regex": "^\\S+ \\S+?(\\?\\S*)? \\S+\\r?\\n", "group": 1, "part": "head", "into": "query"},
    {"op": "branch", "when": {"var": "query", "exists": false}, "then": "noq", "else": "loop"},
    {"id": "noq", "op": "set", "var": "query", "value": ""},
    {"id": "loop", "op": "each", "items": ["{{path}}/", "{{path}}/.", "{{path}}%2e", "{{path}}/..;/", "{{path}}%20", "/%2e{{path}}"], "var": "variant", "done": "end"},
    {"id": "attack", "op": "replace", "input": "{{request}}", "regex": "^(\\S+) \\S+ (\\S+\\r?\\n)", "with": "$1 {{variant}}{{query}} $2", "into": "attack"},
    {"id": "send", "op": "send", "request": "", "into": "reply"},
    {"op": "finding",
     "if": {"var": "reply.status", "equals": "200"},
     "check": "forbidden-bypassed", "title": "403/401 bypassed with {{variant}} at {{request.path}}",
     "severity": "high", "confidence": "low", "flow": "reply", "param": "{{variant}}",
     "detail": "The original request was forbidden, but a path-normalisation variant returned 200. Confirm you reached protected content."},
    {"op": "set", "var": "_", "value": "", "next": "loop"},
    {"id": "nopath", "op": "log", "message": "forbidden-bypass needs an HTTP/1.x request line; this request has none", "next": "end"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const IDOR_ID_SWAP: &str = r#"{
  "name": "idor-id-swap",
  "description": "Swap the 'id' query parameter for a value you give (--var id=N) and replay, to test for IDOR/BOLA. To test another parameter name, copy this workflow and edit the two regexes. Review whether you read another user's object.",
  "max_sends": 1,
  "policy": {"methods": ["GET", "HEAD", "OPTIONS", "POST"]},
  "params": {"id": "1"},
  "connections": [{"from": {"step": "attack", "port": "value"}, "to": {"step": "send", "port": "request"}}],
  "steps": [
    {"op": "extract", "from": "request", "regex": "[?&]id=([^&\\s]+)", "group": 1, "part": "head", "into": "orig"},
    {"op": "branch", "when": {"var": "orig", "exists": false}, "then": "warn"},
    {"op": "branch", "when": {"var": "orig", "equals": "{{id}}"}, "then": "same"},
    {"id": "attack", "op": "replace", "input": "{{request}}", "regex": "([?&]id=)[^&\\s]+", "with": "${1}{{id}}", "into": "attack"},
    {"id": "send", "op": "send", "request": "", "into": "reply"},
    {"op": "finding",
     "if": {"var": "reply.status", "equals": "200"},
     "check": "idor", "title": "id={{id}} returned 200 at {{request.path}} (was id={{orig}})",
     "severity": "medium", "confidence": "low", "flow": "reply", "param": "id",
     "detail": "The request for another object id returned 200. Compare the body with the original to confirm you read data belonging to another user.",
     "next": "end"},
    {"op": "stop", "next": "end"},
    {"id": "warn", "op": "log", "message": "no id parameter in the query", "next": "end"},
    {"id": "same", "op": "log", "message": "the id is already {{id}}; pass a different --var id=", "next": "end"},
    {"id": "end", "op": "stop"}
  ]
}"#;

// --- Console recon scripts (run a tool on the daemon host) ---------------
//
// Each runs a recon command filled from the right-clicked flow and opens a
// streaming console (watch it in the Console view). The command uses the
// argv form (`args`), so the program and each argument go to the OS as
// separate items with NO shell: a value taken from the flow, such as
// `{{host}}` or `{{url}}`, lands as one whole argument and can never inject a
// shell command (no `;`, `|`, `&&`, backticks or redirection are
// interpreted). The program (args[0]) is always fixed text, so it is never a
// flow-chosen `.bat`/`.cmd` that Windows would run through cmd.exe. The
// commands are the tools that ship with Windows 10/11 (nslookup, ping,
// tracert, curl) and also work where those exist on other systems; `ping`
// and `tracert` use Windows flag spellings. Running these needs the console
// shell switch on (a person switches it on; agents never run them).

const CONSOLE_DNS_LOOKUP: &str = r#"{
  "name": "dns-lookup",
  "description": "Resolve the host's A/AAAA records with nslookup. Fill the host from the right-clicked flow or site-map node. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"host": null},
  "menu": {"label": "Recon/DNS/Resolve host", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["nslookup", "{{host}}"], "into": "console"},
    {"op": "output", "value": "nslookup {{host}} — watch console #{{console}} in the Console view"}
  ]
}"#;

const CONSOLE_DNS_MX: &str = r#"{
  "name": "dns-mx",
  "description": "Look up the host's MX (mail) records with nslookup. Fill the host from the flow. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"host": null},
  "menu": {"label": "Recon/DNS/MX records", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["nslookup", "-type=MX", "{{host}}"], "into": "console"},
    {"op": "output", "value": "nslookup -type=MX {{host}} — watch console #{{console}}"}
  ]
}"#;

const CONSOLE_DNS_TXT: &str = r#"{
  "name": "dns-txt",
  "description": "Look up the host's TXT records with nslookup (SPF, verification tokens, and the like). Fill the host from the flow. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"host": null},
  "menu": {"label": "Recon/DNS/TXT records", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["nslookup", "-type=TXT", "{{host}}"], "into": "console"},
    {"op": "output", "value": "nslookup -type=TXT {{host}} — watch console #{{console}}"}
  ]
}"#;

const CONSOLE_DNS_NS: &str = r#"{
  "name": "dns-ns",
  "description": "Look up the host's authoritative name servers (NS records) with nslookup. Fill the host from the flow. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"host": null},
  "menu": {"label": "Recon/DNS/Name servers", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["nslookup", "-type=NS", "{{host}}"], "into": "console"},
    {"op": "output", "value": "nslookup -type=NS {{host}} — watch console #{{console}}"}
  ]
}"#;

const CONSOLE_PING: &str = r#"{
  "name": "ping-host",
  "description": "Send four ICMP echo requests to the host with ping (Windows flag spelling -n 4). Fill the host from the flow. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"host": null},
  "menu": {"label": "Recon/Ping host (4 packets)", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["ping", "-n", "4", "{{host}}"], "into": "console"},
    {"op": "output", "value": "ping -n 4 {{host}} — watch console #{{console}}"}
  ]
}"#;

const CONSOLE_TRACEROUTE: &str = r#"{
  "name": "traceroute",
  "description": "Trace the network path to the host with tracert (-d skips reverse DNS). Fill the host from the flow. Windows tracert; use traceroute elsewhere. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"host": null},
  "menu": {"label": "Recon/Traceroute to host", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["tracert", "-d", "{{host}}"], "into": "console"},
    {"op": "output", "value": "tracert -d {{host}} — watch console #{{console}}"}
  ]
}"#;

const CONSOLE_HTTP_HEADERS: &str = r#"{
  "name": "http-headers",
  "description": "Fetch just the response headers (HEAD) with curl. The URL comes from the flow; curl is restricted to http/https. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"url": null},
  "menu": {"label": "Recon/HTTP/Response headers", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["curl", "-sS", "--proto", "=http,https", "--max-time", "20", "-I", "--url", "{{url}}"], "into": "console"},
    {"op": "output", "value": "curl -I {{url}} — watch console #{{console}}"}
  ]
}"#;

const CONSOLE_HTTP_FETCH: &str = r#"{
  "name": "http-fetch",
  "description": "Fetch the URL with curl, showing headers and following redirects (-i -L). The URL comes from the flow; curl and its redirects are restricted to http/https. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"url": null},
  "menu": {"label": "Recon/HTTP/Fetch (follow redirects)", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["curl", "-sS", "--proto", "=http,https", "--proto-redir", "=http,https", "--max-time", "20", "-i", "-L", "--url", "{{url}}"], "into": "console"},
    {"op": "output", "value": "curl -iL {{url}} — watch console #{{console}}"}
  ]
}"#;

const CONSOLE_TLS_HANDSHAKE: &str = r#"{
  "name": "tls-handshake",
  "description": "Show the TLS handshake and certificate chain for an https URL with curl -v (verbose, HEAD only). The URL comes from the flow and must be https. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"url": null},
  "menu": {"label": "Recon/TLS handshake (verbose)", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["curl", "-sS", "--proto", "=https", "--max-time", "20", "-v", "-I", "--url", "{{url}}"], "into": "console"},
    {"op": "output", "value": "curl -v -I {{url}} — TLS details on stderr, console #{{console}}"}
  ]
}"#;

const CONSOLE_HTTP_TIMING: &str = r#"{
  "name": "http-timing",
  "description": "Measure DNS, connect, TLS and time-to-first-byte for the URL with curl -w (HEAD only). The URL comes from the flow; curl is restricted to http/https. Needs the console shell switch on.",
  "max_sends": 0,
  "params": {"url": null},
  "menu": {"label": "Recon/HTTP/Timing breakdown", "on": ["request", "endpoint"]},
  "steps": [
    {"op": "console", "args": ["curl", "-sS", "--proto", "=http,https", "--max-time", "20", "-I", "-w", "\ndns %{time_namelookup}s connect %{time_connect}s tls %{time_appconnect}s ttfb %{time_starttransfer}s total %{time_total}s\n", "--url", "{{url}}"], "into": "console"},
    {"op": "output", "value": "curl timing for {{url}} — watch console #{{console}}"}
  ]
}"#;

// --- Playbooks (job steps chaining the tools) -----------------------------
//
// The four playbooks of the playbook runner, rebuilt as workflows: each step
// is a `job` the workflow starts and waits for, under the workflow's own
// policy (hosts, rate, budget, daily cap, minutes). A step that finds
// nothing to do (no scripts with source maps, no stored flows to mine)
// records why in a variable and the run goes on.

const NEW_TARGET_SWEEP: &str = r#"{
  "name": "new-target-sweep",
  "description": "Crawl the app in a browser (with JS Miner seeds), fetch its source maps, run content discovery and Param Miner, actively scan the seed's subtree including the hidden inputs mining found, then list the findings. Give --var seed=URL.",
  "max_sends": 15000,
  "params": {"seed": null},
  "policy": {
    "max_requests": 15000, "rate": 10, "daily_cap": 30000, "max_minutes": 240,
    "tools": ["browser_crawl", "js_map_fetch", "discover", "mine", "active_scan"]
  },
  "steps": [
    {"op": "replace", "input": "{{seed}}", "regex": "^[a-zA-Z]+://([^/:?#]+).*$", "with": "$1", "into": "host"},
    {"op": "job", "tool": "browser_crawl", "params": "{\"seeds\": [\"{{seed}}\"], \"js_seeds\": true}", "into": "crawl", "error": "crawl_error"},
    {"op": "job", "tool": "js_map_fetch", "params": "{\"host\": \"{{host}}\", \"guess\": true}", "into": "maps", "error": "maps_error"},
    {"op": "job", "tool": "discover", "params": "{\"urls\": [\"{{seed}}\"], \"observed\": true, \"params\": true}", "into": "found", "error": "found_error"},
    {"op": "job", "tool": "mine", "params": "{\"url\": \"{{seed}}\"}", "into": "mined", "error": "mine_error"},
    {"op": "job", "tool": "active_scan", "params": "{\"url\": \"{{seed}}\", \"found_inputs\": true}", "into": "scan", "error": "scan_error"},
    {"op": "findings", "params": "{\"host\": \"{{host}}\", \"tiers\": [\"confirmed\", \"likely\"]}", "into": "known"},
    {"op": "output", "value": "{{known.count}} confirmed or likely finding(s) on {{host}}"}
  ]
}"#;

const API_ASSESSMENT: &str = r#"{
  "name": "api-assessment",
  "description": "For a stored API model (--var api=ID): refresh its coverage from captured traffic, probe for undocumented endpoints, run the authorization matrix over the model's identities, actively scan its operations, then list the findings.",
  "max_sends": 12000,
  "params": {"api": null},
  "policy": {
    "max_requests": 12000, "rate": 10, "daily_cap": 30000, "max_minutes": 240,
    "tools": ["api_rematch", "api_undocumented", "api_authz", "active_scan"]
  },
  "steps": [
    {"op": "job", "tool": "api_rematch", "params": "{\"api\": {{api}}}", "into": "coverage"},
    {"op": "job", "tool": "api_undocumented", "params": "{\"api\": {{api}}}", "into": "undocumented", "error": "undocumented_error"},
    {"op": "job", "tool": "api_authz", "params": "{\"api\": {{api}}}", "into": "authz", "error": "authz_error"},
    {"op": "job", "tool": "active_scan", "params": "{\"api\": {{api}}, \"found_inputs\": true}", "into": "scan", "error": "scan_error"},
    {"op": "findings", "params": "{\"source\": \"api\", \"tiers\": [\"confirmed\", \"likely\", \"tentative\"]}", "into": "api_findings"},
    {"op": "output", "value": "coverage refreshed; {{api_findings.count}} API finding(s) stored"}
  ]
}"#;

const MULTI_ROLE_ACCESS: &str = r#"{
  "name": "multi-role-access",
  "description": "No spec needed: crawl the app once as each identity (--var identities=alice,bob: session profiles, one per role), build an API model from the captured traffic, run the authorization matrix over those roles, then list the access findings. Give --var seed=URL too.",
  "max_sends": 15000,
  "params": {"seed": null, "identities": null},
  "policy": {
    "max_requests": 15000, "rate": 10, "daily_cap": 30000, "max_minutes": 240,
    "tools": ["browser_crawl", "api_infer", "api_authz"]
  },
  "steps": [
    {"op": "replace", "input": "{{seed}}", "regex": "^[a-zA-Z]+://([^/:?#]+).*$", "with": "$1", "into": "host"},
    {"op": "replace", "input": "{{identities}}", "regex": "\\s*[,\\s]\\s*", "with": "\n", "into": "roles"},
    {"id": "loop", "op": "each", "list": "{{roles}}", "var": "role", "done": "infer"},
    {"op": "job", "tool": "browser_crawl", "params": "{\"seeds\": [\"{{seed}}\"], \"js_seeds\": true, \"session_profile\": \"{{role}}\"}", "into": "crawl", "error": "crawl_error", "next": "loop"},
    {"id": "infer", "op": "job", "tool": "api_infer", "params": "{\"hosts\": [\"{{host}}\"]}", "into": "model"},
    {"op": "job", "tool": "api_authz", "params": "{\"api\": {{model.id}}, \"identities\": \"{{identities}}\"}", "into": "authz", "error": "authz_error"},
    {"op": "findings", "params": "{\"job\": {{authz.job}}}", "into": "access"},
    {"op": "output", "value": "model {{model.id}}: {{model.operations}} operation(s); {{access.count}} access finding(s)"}
  ]
}"#;

const INFRASTRUCTURE_SWEEP: &str = r#"{
  "name": "infrastructure-sweep",
  "description": "Opt-in and intrusive: probe the seed's top routes for HTTP request smuggling, analyse its cacheable pages for unkeyed inputs (web cache poisoning) and run the host-header injection checks, then list the findings. Give --var seed=URL; the routes must have been captured first.",
  "max_sends": 8000,
  "params": {"seed": null},
  "policy": {
    "max_requests": 8000, "rate": 5, "daily_cap": 20000, "max_minutes": 180,
    "tools": ["smuggle", "mine", "active_scan"]
  },
  "steps": [
    {"op": "replace", "input": "{{seed}}", "regex": "^[a-zA-Z]+://([^/:?#]+).*$", "with": "$1", "into": "host"},
    {"op": "job", "tool": "smuggle", "params": "{\"url\": \"{{seed}}\"}", "into": "smuggling", "error": "smuggle_error"},
    {"op": "job", "tool": "mine", "params": "{\"url\": \"{{seed}}\", \"cache\": true}", "into": "cache", "error": "cache_error"},
    {"op": "job", "tool": "active_scan", "params": "{\"url\": \"{{seed}}\", \"rules\": [\"active/host-header\"]}", "into": "host_header", "error": "host_header_error"},
    {"op": "findings", "params": "{\"host\": \"{{host}}\", \"tiers\": [\"confirmed\", \"likely\", \"tentative\"]}", "into": "known"},
    {"op": "output", "value": "{{known.count}} finding(s) on {{host}}"}
  ]
}"#;

// --- Added starter workflows (monitoring & pentest) ----------------------

const MISSING_SECURITY_HEADERS: &str = r#"{
  "name": "missing-security-headers",
  "description": "Flag an HTML response that is missing common security headers (X-Content-Type-Options, X-Frame-Options, Content-Security-Policy). Useful as a passive hook for posture monitoring.",
  "max_sends": 0,
  "menu": {"label": "Check security headers", "on": ["request", "finding", "endpoint", "result"]},
  "steps": [
    {
      "op": "branch",
      "when": {
        "var": "response",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "branch",
      "when": {
        "not": {
          "var": "response.header.content-type",
          "contains": "text/html",
          "ignore_case": true
        }
      },
      "then": "end"
    },
    {
      "op": "finding",
      "if": {
        "any": [
          {
            "var": "response.header.x-content-type-options",
            "exists": false
          },
          {
            "var": "response.header.x-frame-options",
            "exists": false
          },
          {
            "var": "response.header.content-security-policy",
            "exists": false
          }
        ]
      },
      "check": "missing-headers",
      "title": "Missing security headers at {{request.path}}",
      "severity": "low",
      "confidence": "high",
      "param": "headers",
      "detail": "The HTML response is missing one or more of X-Content-Type-Options, X-Frame-Options or Content-Security-Policy. Review the site's security-header posture."
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const INSECURE_COOKIE: &str = r#"{
  "name": "insecure-cookie",
  "description": "Flag a Set-Cookie that is missing the Secure or HttpOnly attribute. Useful as a passive hook.",
  "max_sends": 0,
  "steps": [
    {
      "op": "branch",
      "when": {
        "var": "response",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "branch",
      "when": {
        "var": "response.header.set-cookie",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "finding",
      "if": {
        "any": [
          {
            "not": {
              "var": "response.header.set-cookie",
              "contains": "Secure",
              "ignore_case": true
            }
          },
          {
            "not": {
              "var": "response.header.set-cookie",
              "contains": "HttpOnly",
              "ignore_case": true
            }
          }
        ]
      },
      "check": "insecure-cookie",
      "title": "Cookie without Secure/HttpOnly at {{request.path}}",
      "severity": "medium",
      "confidence": "low",
      "param": "Set-Cookie",
      "detail": "A Set-Cookie header lacks the Secure or HttpOnly attribute, exposing the cookie to theft over cleartext or via script.",
      "evidence": "{{response.header.set-cookie}}"
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const CACHEABLE_SENSITIVE: &str = r#"{
  "name": "cacheable-sensitive",
  "description": "Flag an authenticated or cookie-bearing 200 response that is cacheable (no no-store/private Cache-Control), which can leak private data from shared caches. Useful as a passive hook.",
  "max_sends": 0,
  "steps": [
    {
      "op": "branch",
      "when": {
        "var": "response",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "finding",
      "if": {
        "all": [
          {
            "var": "response.status",
            "equals": "200"
          },
          {
            "any": [
              {
                "var": "response.header.set-cookie",
                "exists": true
              },
              {
                "var": "request.header.authorization",
                "exists": true
              }
            ]
          },
          {
            "not": {
              "var": "response.header.cache-control",
              "matches": "(?i)(no-store|private|no-cache)"
            }
          }
        ]
      },
      "check": "cacheable-sensitive",
      "title": "Authenticated response is cacheable at {{request.path}}",
      "severity": "medium",
      "confidence": "low",
      "param": "Cache-Control",
      "detail": "The response carries a cookie or was sent with Authorization, yet its Cache-Control does not forbid shared caching. A cache could serve one user's private response to another."
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const DIRECTORY_LISTING: &str = r#"{
  "name": "directory-listing",
  "description": "Flag an auto-generated directory listing (Apache 'Index of /', nginx autoindex, Python SimpleHTTPServer). Useful as a passive hook.",
  "max_sends": 0,
  "steps": [
    {
      "op": "branch",
      "when": {
        "var": "response",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "finding",
      "if": {
        "var": "response.body",
        "matches": "(?i)(<title>Index of /|<h1>Index of /|Directory listing for )"
      },
      "check": "directory-listing",
      "title": "Directory listing exposed at {{request.path}}",
      "severity": "low",
      "confidence": "high",
      "param": "path",
      "detail": "The response is an auto-generated directory listing, which can disclose files that were not meant to be browsable."
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const CSP_UNSAFE: &str = r#"{
  "name": "csp-unsafe",
  "description": "Flag a Content-Security-Policy that weakens itself with unsafe-inline or unsafe-eval. Useful as a passive hook.",
  "max_sends": 0,
  "steps": [
    {
      "op": "branch",
      "when": {
        "var": "response",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "branch",
      "when": {
        "var": "response.header.content-security-policy",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "finding",
      "if": {
        "var": "response.header.content-security-policy",
        "matches": "(?i)(unsafe-inline|unsafe-eval)"
      },
      "check": "csp-unsafe",
      "title": "Weak Content-Security-Policy at {{request.path}}",
      "severity": "low",
      "confidence": "medium",
      "param": "Content-Security-Policy",
      "detail": "The CSP allows unsafe-inline or unsafe-eval, which largely defeats its protection against cross-site scripting.",
      "evidence": "{{response.header.content-security-policy}}"
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const GRAPHQL_INTROSPECTION: &str = r#"{
  "name": "graphql-introspection",
  "description": "Flag a GraphQL response that exposes its schema through introspection (__schema with queryType). Useful as a passive hook.",
  "max_sends": 0,
  "steps": [
    {
      "op": "branch",
      "when": {
        "var": "response",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "finding",
      "if": {
        "all": [
          {
            "var": "response.body",
            "contains": "__schema"
          },
          {
            "var": "response.body",
            "contains": "queryType"
          }
        ]
      },
      "check": "introspection-enabled",
      "title": "GraphQL introspection enabled at {{request.path}}",
      "severity": "medium",
      "confidence": "high",
      "param": "query",
      "detail": "The endpoint answered a GraphQL introspection query, exposing the full schema. Disable introspection in production."
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const SERVER_ERROR_5XX: &str = r#"{
  "name": "server-error-5xx",
  "description": "Flag any 5xx server-error response. Useful as a passive hook to monitor stability and to surface endpoints that break under test input.",
  "max_sends": 0,
  "steps": [
    {
      "op": "branch",
      "when": {
        "var": "response",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "finding",
      "if": {
        "all": [
          {
            "var": "response.status",
            "greater_than": 499
          },
          {
            "var": "response.status",
            "less_than": 600
          }
        ]
      },
      "check": "server-error",
      "title": "Server error {{response.status}} at {{request.path}}",
      "severity": "low",
      "confidence": "high",
      "param": "status",
      "detail": "The server returned a 5xx response. For monitoring, repeated or input-triggered 5xx errors can indicate instability or an unhandled edge an attacker can reach."
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const OPEN_REDIRECT_REFLECTED: &str = r#"{
  "name": "open-redirect-reflected",
  "description": "Flag a redirect (3xx) whose Location echoes an off-site URL taken from a redirect-style query parameter (url, next, redirect, return, dest, continue). Passive, low confidence: confirm it is not an intended same-site redirect.",
  "max_sends": 0,
  "steps": [
    {
      "op": "branch",
      "when": {
        "var": "response",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "branch",
      "when": {
        "not": {
          "var": "response.status",
          "in": [
            "301",
            "302",
            "303",
            "307",
            "308"
          ]
        }
      },
      "then": "end"
    },
    {
      "op": "extract",
      "from": "request",
      "regex": "[?&](?:url|next|redirect|redir|return|returnurl|returnUrl|dest|destination|continue|callback)=([^&\\s]+)",
      "group": 1,
      "part": "head",
      "into": "val"
    },
    {
      "op": "branch",
      "when": {
        "var": "val",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "codec",
      "input": "{{val}}",
      "ops": [
        "url decode"
      ],
      "into": "decval"
    },
    {
      "op": "finding",
      "if": {
        "all": [
          {
            "var": "decval",
            "matches": "(?i)(^//|^https?://|%2f%2f)"
          },
          {
            "any": [
              {
                "var": "response.header.location",
                "contains": "{{decval}}"
              },
              {
                "var": "response.header.location",
                "contains": "{{val}}"
              }
            ]
          }
        ]
      },
      "check": "open-redirect",
      "title": "Redirect reflects an off-site URL parameter at {{request.path}}",
      "severity": "medium",
      "confidence": "low",
      "param": "redirect",
      "detail": "A redirect-style query parameter held an absolute or protocol-relative URL that was echoed into the Location header. If the destination is attacker-controlled this is an open redirect; confirm it is not an intended same-site redirect.",
      "evidence": "{{decval}}"
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const BASIC_AUTH_CLEARTEXT: &str = r#"{
  "name": "basic-auth-cleartext",
  "description": "Flag HTTP Basic credentials sent over cleartext (http://). Useful as a passive hook.",
  "max_sends": 0,
  "steps": [
    {
      "op": "finding",
      "if": {
        "all": [
          {
            "var": "target",
            "starts_with": "http://"
          },
          {
            "var": "request.header.authorization",
            "starts_with": "Basic",
            "ignore_case": true
          }
        ]
      },
      "check": "cleartext-basic-auth",
      "title": "HTTP Basic credentials over cleartext at {{request.path}}",
      "severity": "medium",
      "confidence": "high",
      "param": "Authorization",
      "detail": "The request carried an Authorization: Basic header over plain HTTP, so the base64-encoded credentials travel in the clear."
    },
    {
      "op": "stop"
    }
  ]
}"#;

const TRACE_METHOD: &str = r#"{
  "name": "trace-method",
  "description": "Send the request as TRACE with a probe header and flag it being echoed back (Cross-Site Tracing). Run it on a flow.",
  "max_sends": 1,
  "policy": {
    "methods": [
      "GET",
      "HEAD",
      "OPTIONS",
      "TRACE"
    ]
  },
  "steps": [
    {
      "op": "replace",
      "input": "{{request}}",
      "regex": "^\\S+ ",
      "with": "TRACE ",
      "into": "a1"
    },
    {
      "op": "replace",
      "input": "{{a1}}",
      "regex": "\r\n\r\n",
      "with": "\r\nX-Oxy-Probe: oxytalonxst\r\n\r\n",
      "into": "attack"
    },
    {
      "op": "send",
      "request": "{{attack}}",
      "into": "reply"
    },
    {
      "op": "finding",
      "if": {
        "all": [
          {
            "var": "reply.status",
            "equals": "200"
          },
          {
            "var": "reply.body",
            "contains": "oxytalonxst"
          }
        ]
      },
      "check": "xst",
      "title": "TRACE method enabled (Cross-Site Tracing) at {{request.path}}",
      "severity": "low",
      "confidence": "high",
      "flow": "reply",
      "param": "TRACE",
      "evidence": "oxytalonxst",
      "detail": "The server answered TRACE and echoed the request headers, including the probe header. TRACE should be disabled; combined with another flaw it enables Cross-Site Tracing."
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const SENSITIVE_FILES: &str = r#"{
  "name": "sensitive-files",
  "description": "Request a handful of commonly exposed sensitive files at the target root (.git/config, .env, config backups, cloud credentials, server-status) and flag any that are served. Run it on a flow or --url.",
  "max_sends": 6,
  "steps": [
    {
      "op": "replace",
      "input": "{{target}}",
      "regex": "^[a-zA-Z0-9+.-]+://",
      "with": "",
      "into": "authority"
    },
    {
      "id": "loop",
      "op": "each",
      "items": [
        "/.git/config",
        "/.env",
        "/config.php.bak",
        "/.aws/credentials",
        "/server-status",
        "/.svn/entries"
      ],
      "var": "path",
      "done": "end"
    },
    {
      "op": "set",
      "var": "attack",
      "value": "GET {{path}} HTTP/1.1\r\nHost: {{authority}}\r\nUser-Agent: oxytalon\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    },
    {
      "op": "send",
      "request": "{{attack}}",
      "into": "reply"
    },
    {
      "op": "finding",
      "if": {
        "all": [
          {
            "var": "reply.status",
            "equals": "200"
          },
          {
            "var": "reply.body",
            "matches": "(?i)(\\[core\\]|DB_[A-Z]|APP_KEY|SECRET|BEGIN [A-Z ]*PRIVATE KEY|aws_access_key|<\\?php|Apache Server Status)"
          }
        ]
      },
      "check": "sensitive-file",
      "title": "Sensitive file exposed: {{path}} at {{target}}",
      "severity": "high",
      "confidence": "low",
      "flow": "reply",
      "param": "{{path}}",
      "detail": "Requesting {{path}} returned 200 with content that looks like a secret or source file. Confirm whether it is actually exposed."
    },
    {
      "op": "set",
      "var": "_",
      "value": "",
      "next": "loop"
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const BACKUP_FILE_PROBE: &str = r#"{
  "name": "backup-file-probe",
  "description": "Append backup/source suffixes (~, .bak, .old, .orig, .save) to the request path and flag one that is served, which can disclose source or old versions. Run it on a flow.",
  "max_sends": 5,
  "policy": {
    "methods": [
      "GET",
      "HEAD",
      "OPTIONS",
      "POST"
    ]
  },
  "steps": [
    {
      "id": "loop",
      "op": "each",
      "items": [
        "~",
        ".bak",
        ".old",
        ".orig",
        ".save"
      ],
      "var": "sfx",
      "done": "end"
    },
    {
      "op": "replace",
      "input": "{{request}}",
      "regex": "^(\\S+ \\S+?)(\\?\\S*)?( HTTP/\\d[^\\r\\n]*)",
      "with": "$1{{sfx}}$2$3",
      "into": "attack"
    },
    {
      "op": "send",
      "request": "{{attack}}",
      "into": "reply"
    },
    {
      "op": "finding",
      "if": {
        "var": "reply.status",
        "equals": "200"
      },
      "check": "backup-file",
      "title": "Backup/source file may be exposed: {{request.path}}{{sfx}} ({{reply.status}})",
      "severity": "medium",
      "confidence": "low",
      "flow": "reply",
      "param": "{{sfx}}",
      "detail": "Appending {{sfx}} to the path returned 200; it may expose source code or an old version. Compare the body with the original response to confirm."
    },
    {
      "op": "set",
      "var": "_",
      "value": "",
      "next": "loop"
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const REFLECTED_VALUE: &str = r#"{
  "name": "reflected-value",
  "description": "Replace each query-parameter value with a canary and resend, flagging the canary reflected unencoded in the response (a reflected-XSS indicator). Run it on a flow with a query string.",
  "max_sends": 1,
  "policy": {
    "methods": [
      "GET",
      "HEAD",
      "OPTIONS",
      "POST"
    ]
  },
  "menu": {"label": "Test parameter reflection", "on": ["request", "finding", "endpoint", "result"]},
  "steps": [
    {
      "op": "extract",
      "from": "request",
      "regex": "^\\S+ (\\S+)",
      "group": 1,
      "part": "head",
      "into": "tgt"
    },
    {
      "op": "branch",
      "when": {
        "var": "tgt",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "branch",
      "when": {
        "not": {
          "var": "tgt",
          "contains": "?"
        }
      },
      "then": "end"
    },
    {
      "op": "replace",
      "input": "{{request}}",
      "regex": "([?&][^=&\\s]+=)[^&\\s]*",
      "with": "${1}oxyRxZ9k",
      "into": "attack"
    },
    {
      "op": "send",
      "request": "{{attack}}",
      "into": "reply"
    },
    {
      "op": "finding",
      "if": {
        "var": "reply.body",
        "contains": "oxyRxZ9k"
      },
      "check": "reflected-input",
      "title": "Query input reflected unencoded at {{request.path}}",
      "severity": "low",
      "confidence": "low",
      "flow": "reply",
      "param": "query",
      "evidence": "oxyRxZ9k",
      "detail": "A canary placed in the query parameters was reflected verbatim in the response, so the endpoint may be vulnerable to reflected XSS. Confirm the reflection context and whether it is escaped."
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const OPTIONS_ALLOW: &str = r#"{
  "name": "options-allow",
  "description": "Send an OPTIONS request and flag the Allow header advertising state-changing or risky methods (PUT, DELETE, PATCH, TRACE, CONNECT). Run it on a flow.",
  "max_sends": 1,
  "steps": [
    {
      "op": "replace",
      "input": "{{request}}",
      "regex": "^\\S+ ",
      "with": "OPTIONS ",
      "into": "attack"
    },
    {
      "op": "send",
      "request": "{{attack}}",
      "into": "reply"
    },
    {
      "op": "extract",
      "from": "reply",
      "header": "allow",
      "into": "allow"
    },
    {
      "op": "branch",
      "when": {
        "var": "allow",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "finding",
      "if": {
        "var": "allow",
        "matches": "(?i)(PUT|DELETE|PATCH|TRACE|CONNECT)"
      },
      "check": "dangerous-methods",
      "title": "Risky HTTP methods allowed at {{request.path}}",
      "severity": "low",
      "confidence": "low",
      "flow": "reply",
      "param": "Allow",
      "evidence": "{{allow}}",
      "detail": "The OPTIONS response advertises methods that can change or disclose data. Verify they are intended and access-controlled."
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const SECURITY_TXT: &str = r#"{
  "name": "security-txt",
  "description": "Check whether the target publishes /.well-known/security.txt (RFC 9116) and flag its absence. Run it on a flow or --url; useful for posture monitoring.",
  "max_sends": 1,
  "steps": [
    {
      "op": "replace",
      "input": "{{target}}",
      "regex": "^[a-zA-Z0-9+.-]+://",
      "with": "",
      "into": "authority"
    },
    {
      "op": "set",
      "var": "attack",
      "value": "GET /.well-known/security.txt HTTP/1.1\r\nHost: {{authority}}\r\nUser-Agent: oxytalon\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    },
    {
      "op": "send",
      "request": "{{attack}}",
      "into": "reply"
    },
    {
      "op": "branch",
      "when": {
        "var": "reply",
        "exists": false
      },
      "then": "end"
    },
    {
      "op": "finding",
      "if": {
        "not": {
          "var": "reply.status",
          "equals": "200"
        }
      },
      "check": "no-security-txt",
      "title": "No security.txt published ({{reply.status}}) at {{target}}",
      "severity": "info",
      "confidence": "high",
      "flow": "reply",
      "param": "security.txt",
      "detail": "GET /.well-known/security.txt did not return 200, so the site publishes no security.txt (RFC 9116) describing how to report vulnerabilities. A best-practice gap, useful for posture monitoring."
    },
    {
      "id": "end",
      "op": "stop"
    }
  ]
}"#;

const INSPECT_JWT: &str = r#"{
  "name": "inspect-jwt",
  "description": "Find a JWT in the request Authorization header or the response body, decode its header and claims, and flag an unsigned token (alg none) or one with no expiry. A passive, read-only check.",
  "max_sends": 0,
  "menu": {"label": "Inspect JWT", "on": ["request", "finding", "endpoint", "result"]},
  "steps": [
    {"op": "extract", "from": "request", "header": "authorization", "regex": "(?i)bearer\\s+([A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*)", "group": 1, "into": "jwt"},
    {"op": "branch", "when": {"var": "jwt", "exists": true}, "then": "decode"},
    {"op": "branch", "when": {"var": "response", "exists": false}, "then": "end"},
    {"op": "extract", "from": "response", "regex": "(eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*)", "group": 1, "into": "jwt"},
    {"op": "branch", "when": {"var": "jwt", "exists": false}, "then": "end"},
    {"id": "decode", "op": "extract", "from": "jwt", "regex": "^([^.]+)", "group": 1, "into": "h64"},
    {"op": "extract", "from": "jwt", "regex": "^[^.]+\\.([^.]+)", "group": 1, "into": "c64"},
    {"op": "codec", "input": "{{h64}}", "ops": ["base64url decode"], "into": "header"},
    {"op": "codec", "input": "{{c64}}", "ops": ["base64url decode"], "into": "claims"},
    {"op": "finding",
     "if": {"var": "header", "matches": "(?i)\"alg\"\\s*:\\s*\"none\""},
     "check": "jwt-alg-none", "title": "Unsigned JWT (alg none) at {{request.path}}",
     "severity": "high", "confidence": "high", "param": "jwt",
     "detail": "A JWT using \"alg\":\"none\" was seen in traffic. If the server accepts it the signature is not verified and the token can be forged.",
     "evidence": "{{header}}"},
    {"op": "finding",
     "if": {"not": {"var": "claims", "contains": "\"exp\""}},
     "check": "jwt-no-expiry", "title": "JWT without an expiry at {{request.path}}",
     "severity": "low", "confidence": "medium", "param": "jwt",
     "detail": "The JWT carries no exp claim, so it does not expire on its own. Review the token lifetime.",
     "evidence": "{{claims}}"},
    {"op": "log", "message": "JWT header {{header}} claims {{claims}}"},
    {"op": "output", "value": "JWT header: {{header}}\nclaims: {{claims}}"},
    {"id": "end", "op": "stop"}
  ]
}"#;

const TEST_AUTHORIZATION: &str = r#"{
  "name": "test-authorization",
  "description": "Resend the request without its Authorization, Cookie and API-key headers and compare the response with the original. A reply served the same without credentials suggests missing authorization. Run it on a request; safe methods only.",
  "max_sends": 2,
  "menu": {"label": "Test authorization", "on": ["request", "finding", "endpoint", "result"]},
  "policy": {"methods": ["GET", "HEAD", "OPTIONS"]},
  "steps": [
    {"op": "send", "request": "{{request}}", "into": "base"},
    {"op": "branch", "when": {"var": "base", "exists": false}, "then": "refused"},
    {"op": "replace", "input": "{{request}}", "regex": "(?i)\\r\\n(authorization|cookie|x-api-key|api-key|x-auth-token|x-access-token): [^\\r\\n]*", "with": "", "into": "stripped"},
    {"op": "branch", "when": {"var": "stripped", "equals": "{{request}}"}, "then": "nocreds"},
    {"op": "send", "request": "{{stripped}}", "into": "anon"},
    {"op": "branch", "when": {"var": "anon", "exists": false}, "then": "refused"},
    {"op": "set", "var": "s0", "value": "{{base.status}}"},
    {"op": "set", "var": "s1", "value": "{{anon.status}}"},
    {"op": "set", "var": "b0", "value": "{{base.body}}"},
    {"op": "set", "var": "b1", "value": "{{anon.body}}"},
    {"op": "javascript",
     "code": "var s0=vars.s0,s1=vars.s1,b0=vars.b0||'',b1=vars.b1||'';if(s1==='401'||s1==='403'||s1==='407'){'enforced';}else if(s0!==s1){'different';}else{var same=b0===b1;if(!same&&b0.length&&b1.length){var n=Math.min(b0.length,b1.length),m=Math.max(b0.length,b1.length),c=0;for(var i=0;i<n;i++){if(b0[i]===b1[i])c++;}same=c/m>0.8;}same?'same':'different';}",
     "into": "verdict"},
    {"op": "finding",
     "if": {"var": "verdict", "equals": "same"},
     "check": "missing-authorization", "title": "Request served without its credentials at {{request.path}}",
     "severity": "high", "confidence": "low", "flow": "anon", "param": "credentials",
     "detail": "Removing the Authorization, Cookie and API-key headers left the response unchanged ({{s1}} vs {{s0}}). The endpoint may not enforce authorization. Confirm by hand before reporting.",
     "evidence": "{{s1}}"},
    {"op": "branch", "when": {"var": "verdict", "equals": "enforced"}, "then": "logenf"},
    {"op": "branch", "when": {"var": "verdict", "equals": "different"}, "then": "logdiff"},
    {"op": "stop"},
    {"id": "logenf", "op": "log", "message": "stripped request got {{s1}} (was {{s0}}): authorization looks enforced", "next": "end"},
    {"id": "logdiff", "op": "log", "message": "stripped request got {{s1}} (was {{s0}}): the response differs, authorization looks enforced", "next": "end"},
    {"id": "nocreds", "op": "log", "message": "the request carries no Authorization, Cookie or API-key header to strip", "next": "end"},
    {"id": "refused", "op": "log", "message": "a request was refused (out of scope or by the workflow policy); authorization not tested", "next": "end"},
    {"id": "end", "op": "stop"}
  ]
}"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::library;
    use std::collections::BTreeSet;

    #[test]
    fn every_builtin_compiles_and_names_match() {
        let mut names = BTreeSet::new();
        for b in library::builtins() {
            let wf = b.workflow();
            assert_eq!(wf.name, b.name, "name field matches the catalogue id");
            assert!(names.insert(b.name), "duplicate built-in name {}", b.name);
            // Passive built-ins must be eligible as offline hooks.
            if b.kind == Kind::Passive {
                assert!(!wf.sends(), "{} is passive but has a send step", b.name);
                assert!(wf.commands().is_empty(), "{} runs a command", b.name);
            } else if b.kind == Kind::Playbook {
                assert!(!wf.tools().is_empty(), "{} starts no tool", b.name);
                assert!(PLAYBOOKS.contains(&b.name), "{} not listed", b.name);
            } else if b.kind == Kind::Console {
                // A console script runs a recon command and sends no HTTP.
                assert!(wf.shells(), "{} is a console script but runs none", b.name);
                assert!(!wf.sends(), "{} is a console script but sends", b.name);
            } else {
                assert!(wf.sends(), "{} is active but never sends", b.name);
            }
        }
        assert!(names.len() >= 10, "at least ten starter workflows");
    }

    #[test]
    fn lookup_finds_and_misses() {
        assert!(library::builtin("jwt-none").is_some());
        assert!(library::builtin("no-such").is_none());
    }
}
