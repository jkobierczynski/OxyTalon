use super::*;

/// Build a JWT-shaped token whose payload carries `role`, for the Supabase
/// key tests (only the payload matters; the signature is ignored).
fn jwt_with_role(role: &str) -> String {
    const HEADER: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"; // {"alg":"HS256","typ":"JWT"}
    let payload = b64url_encode(format!("{{\"role\":\"{role}\",\"iss\":\"supabase\"}}").as_bytes());
    format!("{HEADER}.{payload}.c2ln")
}

fn b64url_encode(data: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18 & 63) as usize] as char);
        out.push(B64[(n >> 12 & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6 & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64[(n & 63) as usize] as char);
        }
    }
    out
}

fn ex<'a>(method: &'a str, url: &'a str, req_head: &'a str) -> Exchange<'a> {
    Exchange {
        method,
        url,
        status: 200,
        req_head,
        req_body: "",
        resp_head: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n",
        resp_body: "",
    }
}

// ---- Supabase --------------------------------------------------------------

#[test]
fn supabase_host_and_table_detected() {
    let anon = jwt_with_role("anon");
    let head = format!(
        "GET /rest/v1/profiles?select=* HTTP/1.1\r\nHost: abcd.supabase.co\r\napikey: {anon}\r\n\r\n"
    );
    let a = analyze(&ex(
        "GET",
        "https://abcd.supabase.co/rest/v1/profiles?select=*",
        &head,
    ));
    let s = a.supabase.expect("supabase seen");
    assert_eq!(s.base, "https://abcd.supabase.co");
    assert_eq!(s.table.as_deref(), Some("profiles"));
    assert_eq!(s.role.as_deref(), Some("anon"));
    assert_eq!(s.apikey.as_deref(), Some(anon.as_str()));
    assert!(a.issues.iter().any(|i| i.severity == "info"
        && i.title.contains("Supabase")
        && i.detail.contains("anon key is public")));
}

#[test]
fn supabase_service_role_key_is_critical() {
    let svc = jwt_with_role("service_role");
    let head = format!(
        "GET /rest/v1/users HTTP/1.1\r\nHost: xy.supabase.co\r\nAuthorization: Bearer {svc}\r\n\r\n"
    );
    let a = analyze(&ex("GET", "https://xy.supabase.co/rest/v1/users", &head));
    assert_eq!(
        a.supabase.as_ref().unwrap().role.as_deref(),
        Some("service_role")
    );
    let issue = a
        .issues
        .iter()
        .find(|i| i.title.contains("service_role"))
        .expect("service_role issue");
    assert_eq!(issue.severity, "critical");
    // The evidence never carries the whole key.
    assert!(!issue.evidence.contains(&svc));
}

#[test]
fn self_hosted_postgrest_by_server_header() {
    let mut e = ex(
        "GET",
        "https://api.example.test/rest/v1/items",
        "GET /rest/v1/items HTTP/1.1\r\nHost: api.example.test\r\n\r\n",
    );
    e.resp_head = "HTTP/1.1 200 OK\r\nServer: postgrest/12.0\r\n\r\n";
    let a = analyze(&e);
    assert_eq!(
        a.supabase.as_ref().unwrap().base,
        "https://api.example.test"
    );
}

#[test]
fn an_ordinary_site_is_not_supabase() {
    let a = analyze(&ex(
        "GET",
        "https://shop.example.test/products",
        "GET /products HTTP/1.1\r\nHost: shop.example.test\r\n\r\n",
    ));
    assert!(a.supabase.is_none());
    assert!(a.firebase.is_none());
    assert!(a.next_actions.is_empty());
    assert!(a.issues.is_empty());
}

// ---- Firebase --------------------------------------------------------------

#[test]
fn firebase_rtdb_endpoint_detected() {
    let a = analyze(&ex(
        "GET",
        "https://demo-app.firebaseio.com/users.json",
        "GET /users.json HTTP/1.1\r\nHost: demo-app.firebaseio.com\r\n\r\n",
    ));
    let f = a.firebase.expect("firebase seen");
    assert_eq!(f.db, "https://demo-app.firebaseio.com");
    assert_eq!(f.path.as_deref(), Some("/users.json"));
    assert!(!f.firestore);
}

#[test]
fn firebase_databasefield_region_host() {
    assert!(looks_like_firebase_db(
        "https://x-default-rtdb.europe-west1.firebasedatabase.app/"
    ));
}

#[test]
fn firebase_config_in_a_bundle_is_found() {
    let mut e = ex(
        "GET",
        "https://app.example.test/_next/static/chunks/main.js",
        "GET /_next/static/chunks/main.js HTTP/1.1\r\nHost: app.example.test\r\n\r\n",
    );
    e.resp_head = "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n";
    e.resp_body = r#"const c={apiKey:"AIzaSyFAKE",authDomain:"x.firebaseapp.com","databaseURL":"https://proj-1.firebaseio.com",projectId:"proj-1"};"#;
    let a = analyze(&e);
    let f = a.firebase.expect("firebase config seen");
    assert_eq!(f.db, "https://proj-1.firebaseio.com");
    assert!(
        a.issues
            .iter()
            .any(|i| i.title.contains("Firebase configuration"))
    );
}

#[test]
fn firestore_rest_detected() {
    let a = analyze(&ex(
        "GET",
        "https://firestore.googleapis.com/v1/projects/p/databases/(default)/documents/users",
        "GET /v1/projects/p/databases/(default)/documents/users HTTP/1.1\r\nHost: firestore.googleapis.com\r\n\r\n",
    ));
    assert!(a.firebase.as_ref().unwrap().firestore);
}

// ---- Next.js Server Actions ------------------------------------------------

#[test]
fn next_action_call_detected() {
    let head = "POST /dashboard HTTP/1.1\r\nHost: app.test\r\nNext-Action: 7f3a9c1b2e4d5a6b7c8d9e0f1a2b3c4d5e6f7a8b\r\nContent-Type: text/plain\r\n\r\n";
    let a = analyze(&ex("POST", "https://app.test/dashboard", head));
    assert_eq!(a.next_actions.len(), 1);
    let act = &a.next_actions[0];
    assert_eq!(act.source, "call");
    assert_eq!(act.path.as_deref(), Some("/dashboard"));
    assert!(
        a.issues
            .iter()
            .any(|i| i.title.contains("Server Action invoked"))
    );
}

#[test]
fn server_actions_listed_from_a_bundle() {
    let mut e = ex(
        "GET",
        "https://app.test/_next/static/chunks/page.js",
        "GET /_next/static/chunks/page.js HTTP/1.1\r\nHost: app.test\r\n\r\n",
    );
    e.resp_head = "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n";
    e.resp_body = r#"var a=createServerReference("40aa11bb22cc33dd44ee55ff6600112233445566",x,y);
                     var b=(0,r.createServerReference)('aabbccddeeff00112233445566778899aabbccdd');
                     createServerReference("40aa11bb22cc33dd44ee55ff6600112233445566");"#;
    let a = analyze(&e);
    let ids: Vec<&str> = a.next_actions.iter().map(|n| n.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "40aa11bb22cc33dd44ee55ff6600112233445566",
            "aabbccddeeff00112233445566778899aabbccdd"
        ],
        "both ids found once each, in order"
    );
    assert!(a.next_actions.iter().all(|n| n.source == "reference"));
    assert!(
        a.issues
            .iter()
            .any(|i| i.title.contains("found in client bundle"))
    );
}

#[test]
fn a_non_hex_next_action_is_ignored() {
    let head = "POST /x HTTP/1.1\r\nHost: app.test\r\nNext-Action: not-a-hash!\r\n\r\n";
    let a = analyze(&ex("POST", "https://app.test/x", head));
    assert!(a.next_actions.is_empty());
}

// ---- probe requests and verdicts -------------------------------------------

#[test]
fn supabase_probe_request_is_well_formed() {
    let (url, raw) = supabase_probe_request("https://ab.supabase.co", "KEY123", "user profiles");
    let raw = String::from_utf8(raw).unwrap();
    assert_eq!(
        url,
        "https://ab.supabase.co/rest/v1/user%20profiles?select=*&limit=1"
    );
    assert!(raw.starts_with("GET /rest/v1/user%20profiles?select=*&limit=1 HTTP/1.1\r\n"));
    assert!(raw.contains("Host: ab.supabase.co\r\n"));
    assert!(raw.contains("apikey: KEY123\r\n"));
    assert!(raw.contains("Authorization: Bearer KEY123\r\n"));
}

#[test]
fn firebase_probe_request_handles_root_and_paths() {
    let (url, raw) = firebase_probe_request("https://db.firebaseio.com", "");
    assert_eq!(url, "https://db.firebaseio.com/.json?shallow=true");
    assert!(
        String::from_utf8(raw)
            .unwrap()
            .contains("Host: db.firebaseio.com")
    );

    let (url, _) = firebase_probe_request("https://db.firebaseio.com/", "/users/profiles/");
    assert_eq!(
        url,
        "https://db.firebaseio.com/users/profiles.json?shallow=true"
    );
}

#[test]
fn verdicts_read_status_and_body() {
    assert_eq!(supabase_access(200, r#"[{"id":1}]"#), Access::OpenWithData);
    assert_eq!(supabase_access(200, "[]"), Access::OpenEmpty);
    assert_eq!(supabase_access(401, "{}"), Access::Protected);
    assert_eq!(supabase_access(404, ""), Access::Absent);

    assert_eq!(firebase_access(200, r#"{"a":1}"#), Access::OpenWithData);
    assert_eq!(firebase_access(200, "null"), Access::OpenEmpty);
    assert_eq!(firebase_access(401, "Permission denied"), Access::Protected);
    assert!(Access::OpenWithData.is_open());
    assert!(!Access::Protected.is_open());
}
