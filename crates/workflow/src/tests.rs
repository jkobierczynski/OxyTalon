use std::collections::BTreeMap;

use oxytalon_model::Severity;

use crate::*;

/// A host that answers from a list and records what was sent.
#[derive(Default)]
struct FakeHost {
    answers: Vec<Result<Sent, HostError>>,
    sent: Vec<SendRequest>,
    stop_after: Option<usize>,
    commands: Vec<CommandRequest>,
    command_answers: Vec<Result<CommandDone, HostError>>,
    jobs: Vec<JobRequest>,
    job_answers: Vec<Result<JobDone, HostError>>,
    reads: Vec<ReadRequest>,
    read_answers: Vec<Result<String, HostError>>,
    /// Record findings as they are raised (ids from 100).
    records: bool,
    findings: Vec<RaisedFinding>,
}

impl Host for FakeHost {
    fn send(
        &mut self,
        req: SendRequest,
    ) -> impl std::future::Future<Output = Result<Sent, HostError>> + Send {
        self.sent.push(req);
        let a = if self.answers.is_empty() {
            Err(HostError::Failed("no answer".into()))
        } else {
            self.answers.remove(0)
        };
        async move { a }
    }

    fn command(
        &mut self,
        req: CommandRequest,
    ) -> impl std::future::Future<Output = Result<CommandDone, HostError>> + Send {
        self.commands.push(req);
        let a = if self.command_answers.is_empty() {
            Err(HostError::Failed("no answer".into()))
        } else {
            self.command_answers.remove(0)
        };
        async move { a }
    }

    fn job(
        &mut self,
        req: JobRequest,
    ) -> impl std::future::Future<Output = Result<JobDone, HostError>> + Send {
        self.jobs.push(req);
        let a = if self.job_answers.is_empty() {
            Err(HostError::Failed("no answer".into()))
        } else {
            self.job_answers.remove(0)
        };
        async move { a }
    }

    fn read(
        &mut self,
        req: ReadRequest,
    ) -> impl std::future::Future<Output = Result<String, HostError>> + Send {
        self.reads.push(req);
        let a = if self.read_answers.is_empty() {
            Err(HostError::Failed("no answer".into()))
        } else {
            self.read_answers.remove(0)
        };
        async move { a }
    }

    fn finding(
        &mut self,
        f: RaisedFinding,
    ) -> impl std::future::Future<Output = Result<Option<FindingDone>, HostError>> + Send {
        let a = if !self.records {
            Ok(None)
        } else if f.mode == FindingMode::Update && !self.findings.iter().any(|g| g.check == f.check)
        {
            Err(HostError::Failed("no finding to update".into()))
        } else {
            let id = 100 + self.findings.len() as i64;
            Ok(Some(FindingDone {
                id,
                new: true,
                attachments: f.screenshot_flow.map(|_| vec![9]).unwrap_or_default(),
                json: serde_json::json!({"id": id, "tier": "confirmed"}).to_string(),
            }))
        };
        self.findings.push(f);
        async move { a }
    }

    fn stopped(&self) -> bool {
        self.stop_after.is_some_and(|n| self.sent.len() >= n)
    }
}

fn ok(resp: &str, flow: i64) -> Result<Sent, HostError> {
    Ok(Sent {
        response: resp.as_bytes().to_vec(),
        flow_id: Some(flow),
        error: None,
    })
}

fn wf(json: &str) -> Compiled {
    Workflow::from_json(json.as_bytes())
        .unwrap_or_else(|e| panic!("{}", e.message))
        .compile()
        .expect("compiles")
}

fn err(json: &str) -> String {
    Workflow::from_json(json.as_bytes())
        .expect_err("should be refused")
        .message
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(f)
}

const REQ: &str = "GET /api/me?id=7 HTTP/1.1\r\nHost: app.test\r\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig\r\nCookie: sid=abc; theme=dark\r\n\r\n";
const RESP: &str = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: csrf=tok123; Path=/\r\n\r\n{\"user\":{\"id\":7,\"name\":\"ann\"},\"items\":[{\"id\":\"a1\"}]}";

fn input() -> RunInput {
    RunInput {
        request: Some(REQ.as_bytes().to_vec()),
        response: Some(RESP.as_bytes().to_vec()),
        flow_id: Some(42),
        target: Some("https://app.test".into()),
        ..RunInput::default()
    }
}

fn run_with(c: &Compiled, input: RunInput, host: &mut FakeHost) -> Report {
    block_on(run(c, input, host))
}

#[test]
fn extracts_every_location_and_message_parts() {
    let c = wf(r#"{"name":"x","max_sends":0,"steps":[
        {"op":"extract","from":"request","header":"authorization","regex":"Bearer (.+)","into":"jwt"},
        {"op":"extract","from":"request","cookie":"sid","into":"sid"},
        {"op":"extract","from":"response","cookie":"csrf","into":"csrf"},
        {"op":"extract","from":"response","json":"user.name","into":"name"},
        {"op":"extract","from":"response","json":"$.items[0].id","into":"item"},
        {"op":"extract","from":"response","regex":"\"id\":(\\d+)","part":"body","into":"num"},
        {"op":"set","var":"parts","value":"{{request.method}} {{request.path}} {{response.status}} {{response.header.content-type}}"},
        {"op":"extract","from":"response","header":"x-missing","into":"missing"}
    ]}"#);
    let r = run_with(&c, input(), &mut FakeHost::default());
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(r.vars["jwt"], "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig");
    assert_eq!(r.vars["sid"], "abc");
    assert_eq!(r.vars["csrf"], "tok123");
    assert_eq!(r.vars["name"], "ann");
    assert_eq!(r.vars["item"], "a1");
    assert_eq!(r.vars["num"], "7");
    assert_eq!(r.vars["parts"], "GET /api/me 200 application/json");
    assert!(!r.vars.contains_key("missing"), "not found leaves it unset");
}

#[test]
fn codec_filters_and_replace() {
    let c = wf(r#"{"name":"x","max_sends":0,"steps":[
        {"op":"set","var":"a","value":"hello world"},
        {"op":"codec","input":"{{a}}","ops":["base64 encode"],"into":"b"},
        {"op":"codec","input":"{{b}}","ops":["decode base64","sha256"],"into":"h"},
        {"op":"set","var":"f","value":"{{a|url}}|{{a|upper}}|{{a|len}}|{{b|base64 decode}}"},
        {"op":"replace","input":"{{a}}","regex":"(\\w+) (\\w+)","with":"$2 {{b|len}}","into":"r"}
    ]}"#);
    let r = run_with(&c, RunInput::default(), &mut FakeHost::default());
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(r.vars["b"], "aGVsbG8gd29ybGQ=");
    assert_eq!(
        r.vars["h"],
        "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
    );
    assert_eq!(r.vars["f"], "hello%20world|HELLO WORLD|11|hello world");
    assert_eq!(r.vars["r"], "world 16");
}

#[test]
fn branches_conditions_and_findings() {
    let c = wf(r#"{"name":"jwt-none","max_sends":2,"steps":[
        {"op":"extract","from":"request","header":"authorization","regex":"Bearer ([^.]+)\\.([^.]+)\\.","group":2,"into":"claims"},
        {"op":"branch","when":{"var":"claims","exists":false},"then":"end"},
        {"op":"set","var":"none","value":"eyJhbGciOiJub25lIn0.{{claims}}."},
        {"op":"replace","input":"{{request}}","regex":"Bearer \\S+","with":"Bearer {{none}}","into":"forged"},
        {"op":"send","request":"{{forged}}","into":"reply"},
        {"op":"finding","if":{"all":[{"var":"reply.status","in":["200","201"]},{"not":{"var":"reply.body","contains":"error"}}]},
         "check":"jwt-none","title":"Unsigned JWT accepted at {{request.path}}","severity":"high",
         "detail":"The server answered {{reply.status}}","evidence":"{{none}}","flow":"reply"},
        {"id":"end","op":"stop"},
        {"op":"log","message":"never runs"}
    ]}"#);
    let mut host = FakeHost {
        answers: vec![ok("HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}", 99)],
        ..FakeHost::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(host.sent.len(), 1);
    let sent = String::from_utf8(host.sent[0].raw.clone()).expect("text");
    assert!(
        sent.contains("Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.\r\n"),
        "{sent}"
    );
    assert_eq!(host.sent[0].target, "https://app.test");
    assert_eq!(r.findings.len(), 1);
    let f = &r.findings[0];
    assert_eq!(f.check, "jwt-none");
    assert_eq!(f.title, "Unsigned JWT accepted at /api/me");
    assert_eq!(f.severity, Severity::High);
    assert_eq!(f.flow_id, Some(99));
    assert_eq!(f.detail, "The server answered 200");
    assert!(r.log.is_empty());
    assert_eq!(r.sends[0].status, Some(200));

    // A 401 raises nothing; a request without a JWT jumps to the end.
    let mut host = FakeHost {
        answers: vec![ok("HTTP/1.1 401 Unauthorized\r\n\r\n", 100)],
        ..FakeHost::default()
    };
    assert!(run_with(&c, input(), &mut host).findings.is_empty());
    let mut no_jwt = input();
    no_jwt.request = Some(b"GET / HTTP/1.1\r\nHost: app.test\r\n\r\n".to_vec());
    let mut host = FakeHost::default();
    let r = run_with(&c, no_jwt, &mut host);
    assert_eq!(r.status, RunStatus::Completed);
    assert!(host.sent.is_empty());
}

#[test]
fn a_finding_without_a_send_points_at_the_input_flow() {
    let c = wf(r#"{"name":"x","max_sends":0,"steps":[
        {"op":"finding","if":{"var":"response.body","matches":"(?i)\"name\""},"check":"leak","title":"t"}
    ]}"#);
    let r = run_with(&c, input(), &mut FakeHost::default());
    assert_eq!(r.findings[0].flow_id, Some(42));
}

#[test]
fn sends_are_capped_and_loops_end() {
    let c = wf(r#"{"name":"x","max_sends":3,"steps":[
        {"id":"again","op":"send","request":"GET / HTTP/1.1\r\n\r\n","into":"r"},
        {"op":"branch","when":{"var":"r","exists":true},"then":"again"}
    ]}"#);
    let mut host = FakeHost {
        answers: (0..10).map(|i| ok("HTTP/1.1 200 OK\r\n\r\n", i)).collect(),
        ..FakeHost::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert_eq!(host.sent.len(), 3);
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("max_sends")),
        "{r:?}"
    );

    let c = wf(r#"{"name":"x","max_sends":0,"steps":[
        {"id":"top","op":"set","var":"a","value":"1","next":"top"}
    ]}"#);
    let r = run_with(&c, RunInput::default(), &mut FakeHost::default());
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("loops")),
        "{r:?}"
    );
    assert_eq!(r.steps_run, MAX_EXECUTED);
}

#[test]
fn host_refusals_end_the_run() {
    let c = wf(r#"{"name":"x","steps":[
        {"op":"send","request":"GET / HTTP/1.1\r\n\r\n","target":"https://other.test","into":"r"},
        {"op":"log","message":"after"}
    ]}"#);
    let mut host = FakeHost {
        answers: vec![Err(HostError::OutOfScope(
            "other.test is not in scope".into(),
        ))],
        ..FakeHost::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert!(matches!(r.status, RunStatus::OutOfScope { .. }), "{r:?}");
    assert_eq!(host.sent[0].target, "https://other.test");
    assert!(r.log.is_empty());

    let mut host = FakeHost {
        answers: vec![Err(HostError::Stopped("budget".into()))],
        ..FakeHost::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert!(matches!(r.status, RunStatus::Stopped { .. }), "{r:?}");

    // A send without a response leaves the variable unset.
    let c = wf(r#"{"name":"x","steps":[
        {"op":"send","request":"GET / HTTP/1.1\r\n\r\n","into":"r"},
        {"op":"output","value":"{{r}}"}
    ]}"#);
    let mut host = FakeHost {
        answers: vec![Ok(Sent {
            response: Vec::new(),
            flow_id: Some(5),
            error: Some("timeout".into()),
        })],
        ..FakeHost::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert!(
        matches!(&r.status, RunStatus::Failed { step, error } if step == "#2" && error == "r is not set"),
        "{r:?}"
    );
    assert_eq!(r.sends[0].error.as_deref(), Some("timeout"));
}

#[test]
fn a_stopped_host_stops_before_the_next_step() {
    let c = wf(r#"{"name":"x","steps":[
        {"op":"send","request":"GET / HTTP/1.1\r\n\r\n","into":"r"},
        {"op":"send","request":"GET / HTTP/1.1\r\n\r\n","into":"r"}
    ]}"#);
    let mut host = FakeHost {
        answers: vec![
            ok("HTTP/1.1 200 OK\r\n\r\n", 1),
            ok("HTTP/1.1 200 OK\r\n\r\n", 2),
        ],
        stop_after: Some(1),
        ..FakeHost::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert_eq!(host.sent.len(), 1);
    assert!(matches!(r.status, RunStatus::Stopped { .. }));
}

#[test]
fn params_payload_and_output() {
    let c = wf(
        r#"{"name":"proc","max_sends":0,"params":{"prefix":"x-","suffix":null},"steps":[
        {"op":"output","value":"{{prefix}}{{payload|base64}}{{suffix}}"}
    ]}"#,
    );
    let mut params = BTreeMap::new();
    params.insert("suffix".to_string(), "!".to_string());
    let r = run_with(
        &c,
        RunInput {
            payload: Some(b"ab".to_vec()),
            params: params.clone(),
            ..RunInput::default()
        },
        &mut FakeHost::default(),
    );
    assert_eq!(r.output.as_deref(), Some(&b"x-YWI=!"[..]));

    let r = run_with(&c, RunInput::default(), &mut FakeHost::default());
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("\"suffix\" has no default")),
        "{r:?}"
    );
    params.insert("nope".into(), "1".into());
    let r = run_with(
        &c,
        RunInput {
            params,
            ..RunInput::default()
        },
        &mut FakeHost::default(),
    );
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("no parameter \"nope\"")),
        "{r:?}"
    );
}

#[test]
fn definitions_are_checked() {
    let cases: &[(&str, &str)] = &[
        (r#"{"name":"x","steps":[]}"#, "at least one step"),
        (
            r#"{"name":"1","steps":[{"op":"stop"}]}"#,
            "invalid workflow name",
        ),
        (
            r#"{"name":"x","steps":[{"op":"stop"}],"extra":1}"#,
            "unknown field",
        ),
        (
            r#"{"name":"x","steps":[{"op":"stop","typo":1}]}"#,
            "unknown field",
        ),
        (
            r#"{"name":"x","steps":[{"op":"explode"}]}"#,
            "unknown variant",
        ),
        (
            r#"{"name":"x","steps":[{"op":"set","var":"a","value":"{{nope}}"}]}"#,
            "step 1: unknown variable \"nope\"",
        ),
        (
            r#"{"name":"x","steps":[{"op":"set","var":"a","value":"{{a"}]}"#,
            "unclosed",
        ),
        (
            r#"{"name":"x","steps":[{"op":"set","var":"a.b","value":""}]}"#,
            "invalid variable name",
        ),
        (
            r#"{"name":"x","steps":[{"op":"branch","when":{"var":"request","exists":true},"then":"zz"}]}"#,
            "no step has the id \"zz\"",
        ),
        (
            r#"{"name":"x","steps":[{"id":"a","op":"stop"},{"id":"a","op":"stop"}]}"#,
            "step 2: step id \"a\" is used twice",
        ),
        (
            r#"{"name":"x","steps":[{"op":"extract","from":"request","into":"a"}]}"#,
            "extract needs",
        ),
        (
            r#"{"name":"x","steps":[{"op":"extract","from":"request","header":"a","cookie":"b","into":"a"}]}"#,
            "one of header",
        ),
        (
            r#"{"name":"x","steps":[{"op":"extract","from":"request","regex":"(a)","group":2,"into":"a"}]}"#,
            "group 2 does not exist",
        ),
        (
            r#"{"name":"x","steps":[{"op":"extract","from":"request","regex":"(","into":"a"}]}"#,
            "bad regex",
        ),
        (
            r#"{"name":"x","steps":[{"op":"codec","input":"","ops":["md5"],"into":"a"}]}"#,
            "md5 is not available",
        ),
        (
            r#"{"name":"x","steps":[{"op":"codec","input":"","ops":["sha256 decode"],"into":"a"}]}"#,
            "one-way",
        ),
        (
            r#"{"name":"x","max_sends":0,"steps":[{"op":"send","request":"","into":"a"}]}"#,
            "max_sends is 0",
        ),
        (
            r#"{"name":"x","max_sends":500000,"steps":[{"op":"stop"}]}"#,
            "at most 100000",
        ),
        (
            r#"{"name":"x","steps":[{"op":"stop","if":{"var":"request"}}]}"#,
            "needs exactly one of",
        ),
        (
            r#"{"name":"x","steps":[{"op":"stop","if":{"var":"request","exists":true,"all":[]}}]}"#,
            "one of all, any, not",
        ),
        (
            r#"{"name":"x","steps":[{"op":"stop","if":{"var":"request","equals":"a","contains":"b"}}]}"#,
            "needs exactly one of",
        ),
        (
            r#"{"name":"x","format":2,"steps":[{"op":"stop"}]}"#,
            "format 2 is not supported",
        ),
        (
            r#"{"name":"x","params":{"request":null},"steps":[{"op":"stop"}]}"#,
            "clashes",
        ),
        (
            r#"{"name":"x","steps":[{"op":"finding","check":"c","title":" "}]}"#,
            "needs a title",
        ),
    ];
    for (json, want) in cases {
        let got = err(json);
        assert!(got.contains(want), "{json}\n  got: {got}\n  want: {want}");
    }
}

#[test]
fn definitions_round_trip() {
    let json = r#"{"name":"rt","description":"d","max_sends":2,"params":{"p":"1"},"steps":[
        {"id":"a","op":"set","var":"v","value":"{{p}}","if":{"var":"p","equals":"1","ignore_case":true}},
        {"op":"branch","when":{"any":[{"var":"v","longer_than":3},{"var":"v","greater_than":0}]},"then":"a","else":"b"},
        {"id":"b","op":"send","request":"{{request}}","into":"r","update_content_length":false},
        {"op":"finding","check":"c","title":"t","severity":"low","confidence":"high"},
        {"op":"stop"}
    ]}"#;
    let w = Workflow::from_json(json.as_bytes()).expect("parses");
    let again = Workflow::from_json(w.to_json().as_bytes()).expect("round trips");
    assert_eq!(w, again);
    assert!(w.sends());
}

#[test]
fn offline_runs_transform_a_payload_and_refuse_sends() {
    let c = wf(r#"{"name":"wrap","steps":[
        {"op":"codec","input":"{{payload}}","ops":["base64 encode"],"into":"b"},
        {"op":"output","value":"x-{{b}}"}]}"#);
    let r = run_offline(
        &c,
        RunInput {
            payload: Some(b"hi".to_vec()),
            ..Default::default()
        },
    );
    assert_eq!(r.status, RunStatus::Completed);
    assert_eq!(r.output.as_deref(), Some(&b"x-aGk="[..]));

    let c = wf(r#"{"name":"sender","steps":[{"op":"send","request":"{{request}}","into":"r"}]}"#);
    let r = run_offline(&c, input());
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("without network")),
        "{:?}",
        r.status
    );
}

fn done(output: Result<&str, &str>, flows: &[i64]) -> Result<CommandDone, HostError> {
    Ok(CommandDone {
        hosts: Vec::new(),
        output: output.map(str::to_string).map_err(str::to_string),
        sends: flows.len() as u32,
        flow_ids: flows.to_vec(),
    })
}

#[test]
fn command_steps_pass_params_and_keep_output_and_errors() {
    let c = wf(r#"{"name":"cmds","max_sends":5,"steps":[
        {"op":"set","var":"tok","value":"abc"},
        {"op":"command","extension":"jwt-tools","command":"forge","params":"{\"token\":\"{{tok}}\"}","into":"forged"},
        {"op":"command","extension":"jwt-tools","command":"check","into":"checked","error":"why"},
        {"op":"output","value":"{{forged}}|{{why}}"}
    ]}"#);
    let def = &c.def;
    assert!(def.acts() && !def.sends());
    assert_eq!(def.commands(), ["jwt-tools/check", "jwt-tools/forge"]);
    let mut host = FakeHost {
        command_answers: vec![done(Ok("\"x.y.z\""), &[7, 8]), done(Err("bad token"), &[])],
        ..Default::default()
    };
    let r = block_on(run(&c, RunInput::default(), &mut host));
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(host.commands[0].params, "{\"token\":\"abc\"}");
    assert_eq!(host.commands[0].sends_left, 5);
    // The first command's two sends count against max_sends.
    assert_eq!(host.commands[1].sends_left, 3);
    assert_eq!(host.commands[1].params, "{}");
    assert_eq!(r.output.as_deref(), Some(&b"\"x.y.z\"|bad token"[..]));
    assert_eq!(
        r.sends.iter().filter_map(|s| s.flow_id).collect::<Vec<_>>(),
        [7, 8]
    );

    // Without an error variable, a command error fails the run.
    let c = wf(r#"{"name":"strict","steps":[
        {"op":"command","extension":"jwt-tools","command":"check","into":"out"}]}"#);
    let mut host = FakeHost {
        command_answers: vec![done(Err("nope"), &[])],
        ..Default::default()
    };
    let r = block_on(run(&c, RunInput::default(), &mut host));
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("nope")),
        "{r:?}"
    );
    // Offline runs refuse commands.
    let r = run_offline(&c, RunInput::default());
    assert!(matches!(r.status, RunStatus::Failed { .. }), "{r:?}");
}

#[test]
fn job_steps_start_tools_and_hand_on_their_results() {
    let c = wf(r#"{"name":"chain","max_sends":100,
        "policy":{"tools":["browser_crawl","active_scan"],"max_requests":60},
        "steps":[
        {"op":"job","tool":"browser_crawl","params":"{\"seeds\":[\"https://app.test/\"]}","into":"crawl"},
        {"op":"each","id":"loop","list":"{{crawl.urls}}","var":"u","done":"scan"},
        {"op":"log","message":"url {{u}}","next":"loop"},
        {"op":"job","id":"scan","tool":"active_scan","params":"{\"flows\":\"{{crawl.flows}}\"}","into":"s","error":"why"},
        {"op":"output","value":"{{crawl.endpoints.0.method}} {{crawl.state}} {{crawl.summary.states}}|{{why}}"}
    ]}"#);
    assert!(c.def.acts() && !c.def.sends());
    assert_eq!(c.def.tools(), ["active_scan", "browser_crawl"]);
    let crawl = serde_json::json!({
        "job": 9, "state": "done", "sent": 25, "flows": [3, 4],
        "urls": ["https://app.test/a", "https://app.test/b"],
        "endpoints": [{"method": "POST", "url": "https://app.test/api"}],
        "summary": {"states": 4}
    });
    let mut host = FakeHost {
        job_answers: vec![
            Ok(JobDone {
                output: Ok(crawl.to_string()),
                job_id: Some(9),
                sent: 25,
            }),
            Ok(JobDone {
                output: Err("the scan failed".into()),
                job_id: Some(10),
                sent: 5,
            }),
        ],
        ..Default::default()
    };
    let r = block_on(run(&c, RunInput::default(), &mut host));
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(host.jobs[0].tool, "browser_crawl");
    // The budget is the smaller of max_sends and the policy's max_requests.
    assert_eq!(host.jobs[0].requests_left, 60);
    assert_eq!(host.jobs[1].requests_left, 35, "the crawl's requests count");
    assert_eq!(host.jobs[1].params, "{\"flows\":\"3\n4\"}");
    assert!(
        r.log.iter().any(|l| l.ends_with("url https://app.test/b")),
        "{:?}",
        r.log
    );
    assert!(
        r.log
            .iter()
            .any(|l| l.contains("browser_crawl job #9 sent 25"))
    );
    assert_eq!(
        r.output.as_deref(),
        Some(&b"POST done 4|the scan failed"[..])
    );

    // A refusal without an error variable fails the run; a stop stops it.
    let c = wf(
        r#"{"name":"strict","max_sends":5,"policy":{"tools":["discover"]},
        "steps":[{"op":"job","tool":"discover","into":"d"}]}"#,
    );
    let mut host = FakeHost {
        job_answers: vec![Err(HostError::Refused("hosts".into()))],
        ..Default::default()
    };
    let r = block_on(run(&c, RunInput::default(), &mut host));
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("refused by policy: hosts")),
        "{r:?}"
    );
    let mut host = FakeHost {
        job_answers: vec![Err(HostError::Stopped("budget".into()))],
        ..Default::default()
    };
    let r = block_on(run(&c, RunInput::default(), &mut host));
    assert!(matches!(r.status, RunStatus::Stopped { .. }), "{r:?}");
    // Offline runs never start jobs.
    let r = run_offline(&c, RunInput::default());
    assert!(matches!(r.status, RunStatus::Failed { .. }), "{r:?}");
}

#[test]
fn job_steps_are_checked() {
    for (bad, why) in [
        (
            r#"{"name":"x","max_sends":5,"steps":[{"op":"job","tool":"discover","into":"a"}]}"#,
            "policy does not allow",
        ),
        (
            r#"{"name":"x","max_sends":5,"policy":{"tools":["ffuf"]},"steps":[{"op":"job","tool":"ffuf","into":"a"}]}"#,
            "unknown tool",
        ),
        (
            r#"{"name":"x","max_sends":0,"policy":{"tools":["crawl"]},"steps":[{"op":"job","tool":"crawl","into":"a"}]}"#,
            "max_sends is 0",
        ),
        (
            r#"{"name":"x","max_sends":5,"policy":{"tools":["crawl"]},"steps":[{"op":"job","tool":"crawl","into":"a","error":"a"}]}"#,
            "must differ",
        ),
    ] {
        let e = err(bad);
        assert!(e.contains(why), "{bad}: {e}");
    }
}

#[test]
fn command_steps_are_checked() {
    for bad in [
        r#"{"op":"command","extension":"Bad_Ext","command":"x","into":"a"}"#,
        r#"{"op":"command","extension":"ok-ext","command":"no spaces","into":"a"}"#,
        r#"{"op":"command","extension":"ok-ext","command":"x","into":"a","error":"a"}"#,
        r#"{"op":"command","extension":"ok-ext","command":"x","into":"a","params":"{{nope}}"}"#,
        r#"{"op":"command","extension":"ok-ext","command":"x","into":"a","extra":1}"#,
    ] {
        let text = format!(r#"{{"name":"bad","steps":[{bad}]}}"#);
        assert!(Workflow::from_json(text.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn each_walks_a_fixed_list_and_an_index() {
    let c = wf(r#"{"name":"x","max_sends":0,"steps":[
        {"op":"set","var":"acc","value":""},
        {"id":"loop","op":"each","items":["a","b","c"],"var":"v","index":"i","done":"end"},
        {"op":"set","var":"acc","value":"{{acc}}{{i}}:{{v}} ","next":"loop"},
        {"id":"end","op":"stop"}
    ]}"#);
    let r = run_with(&c, RunInput::default(), &mut FakeHost::default());
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(r.vars["acc"], "0:a 1:b 2:c ");
}

#[test]
fn each_splits_a_list_and_drops_empties() {
    let c = wf(r#"{"name":"x","max_sends":0,"steps":[
        {"op":"set","var":"names","value":"id\nrole\n\ndebug\n"},
        {"op":"set","var":"acc","value":""},
        {"id":"loop","op":"each","list":"{{names}}","var":"v","done":"end"},
        {"op":"set","var":"acc","value":"{{acc}}[{{v}}]","next":"loop"},
        {"id":"end","op":"stop"}
    ]}"#);
    let r = run_with(&c, RunInput::default(), &mut FakeHost::default());
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(r.vars["acc"], "[id][role][debug]");
}

#[test]
fn each_sends_once_per_item() {
    let c = wf(r#"{"name":"verb","max_sends":5,"steps":[
        {"id":"loop","op":"each","items":["POST","PUT","DELETE"],"var":"m","done":"end"},
        {"op":"replace","input":"{{request}}","regex":"^GET","with":"{{m}}","into":"attack"},
        {"op":"send","request":"{{attack}}","into":"reply","next":"loop"},
        {"id":"end","op":"stop"}
    ]}"#);
    let mut host = FakeHost {
        answers: vec![
            ok("HTTP/1.1 200 OK\r\n\r\n", 1),
            ok("HTTP/1.1 403 No\r\n\r\n", 2),
            ok("HTTP/1.1 200 OK\r\n\r\n", 3),
        ],
        ..FakeHost::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(host.sent.len(), 3);
    assert!(host.sent[0].raw.starts_with(b"POST"));
    assert!(host.sent[2].raw.starts_with(b"DELETE"));
}

#[test]
fn each_refuses_bad_shapes() {
    assert!(err(r#"{"name":"x","max_sends":0,"steps":[
        {"id":"l","op":"each","items":["a"],"list":"{{x}}","var":"v","done":"e"},{"id":"e","op":"stop"}]}"#)
        .contains("items or list"));
    assert!(err(r#"{"name":"x","max_sends":0,"steps":[
        {"id":"l","op":"each","items":["a"],"var":"v","index":"v","done":"e"},{"id":"e","op":"stop"}]}"#)
        .contains("must differ"));
    assert!(
        err(r#"{"name":"x","max_sends":0,"steps":[
        {"op":"each","items":["a"],"var":"v","done":"nope"}]}"#)
        .contains("nope")
    );
}

/// The built-in that rewrites the request line, on a whole multi-line
/// request as a flow gives it.
fn builtin_compiled(name: &str) -> Compiled {
    crate::library::builtin(name)
        .expect("built-in")
        .workflow()
        .compile()
        .expect("compiles")
}

#[test]
fn forbidden_bypass_rewrites_only_the_request_line() {
    let c = builtin_compiled("forbidden-bypass");
    let input = RunInput {
        request: Some(
            b"GET /admin/panel?x=1 HTTP/1.1\r\nHost: app.test\r\nAccept-Encoding: gzip, deflate\r\n\r\n"
                .to_vec(),
        ),
        response: Some(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec()),
        flow_id: Some(7),
        target: Some("https://app.test".into()),
        ..RunInput::default()
    };
    let mut host = FakeHost {
        answers: vec![
            ok("HTTP/1.1 403 Forbidden\r\n\r\n", 1),
            ok("HTTP/1.1 200 OK\r\n\r\nsecret", 2),
            ok("HTTP/1.1 403 Forbidden\r\n\r\n", 3),
            ok("HTTP/1.1 403 Forbidden\r\n\r\n", 4),
            ok("HTTP/1.1 403 Forbidden\r\n\r\n", 5),
            ok("HTTP/1.1 403 Forbidden\r\n\r\n", 6),
        ],
        ..FakeHost::default()
    };
    let r = run_with(&c, input, &mut host);
    assert!(matches!(r.status, RunStatus::Completed), "{r:?}");
    let lines: Vec<String> = host
        .sent
        .iter()
        .map(|s| String::from_utf8_lossy(&s.raw).into_owned())
        .collect();
    assert_eq!(lines.len(), 6, "{lines:?}");
    assert!(
        lines[0].starts_with("GET /admin/panel/?x=1 HTTP/1.1\r\nHost: app.test\r\n"),
        "{}",
        lines[0]
    );
    assert!(lines[5].starts_with("GET /%2e/admin/panel?x=1 HTTP/1.1\r\n"));
    for l in &lines {
        // Only the request line changes.
        assert!(
            l.ends_with("\r\nHost: app.test\r\nAccept-Encoding: gzip, deflate\r\n\r\n"),
            "{l}"
        );
    }
    assert_eq!(r.findings.len(), 1, "{r:?}");
}

#[test]
fn forbidden_bypass_without_a_request_line_ends_quietly() {
    let c = builtin_compiled("forbidden-bypass");
    let input = RunInput {
        request: Some(b":method: GET\r\n:path: /admin\r\n\r\n".to_vec()),
        response: Some(b"HTTP/1.1 403 Forbidden\r\n\r\n".to_vec()),
        flow_id: Some(7),
        target: Some("https://app.test".into()),
        ..RunInput::default()
    };
    let mut host = FakeHost::default();
    let r = run_with(&c, input, &mut host);
    assert!(matches!(r.status, RunStatus::Completed), "{r:?}");
    assert!(host.sent.is_empty());
    assert!(r.log.iter().any(|l| l.contains("request line")), "{r:?}");
}

#[test]
fn debug_params_appends_to_a_multi_line_request() {
    let c = builtin_compiled("debug-params");
    let mut host = FakeHost {
        answers: (0..3)
            .map(|i| ok("HTTP/1.1 404 Not Found\r\n\r\n", i))
            .collect(),
        ..FakeHost::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert!(matches!(r.status, RunStatus::Completed), "{r:?}");
    assert_eq!(host.sent.len(), 3);
    assert!(
        host.sent[0]
            .raw
            .starts_with(b"GET /api/me?id=7&debug=1 HTTP/1.1\r\nHost: app.test\r\n"),
        "{}",
        String::from_utf8_lossy(&host.sent[0].raw)
    );
}

const TRACED: &str = r#"{"name": "t", "max_sends": 0, "steps": [
  {"id": "pick", "op": "extract", "from": "request", "header": "authorization", "into": "auth", "pos": [10, 20]},
  {"op": "set", "var": "short", "value": "{{auth|len}}", "if": {"var": "auth", "exists": true}},
  {"op": "set", "var": "never", "value": "x", "if": {"var": "auth", "exists": false}},
  {"op": "output", "value": "{{short}}"}
]}"#;

#[test]
fn positions_are_kept_and_checked() {
    let w = Workflow::from_json(TRACED.as_bytes()).expect("parses");
    assert_eq!(w.steps[0].pos, Some([10.0, 20.0]));
    assert!(w.to_json().contains("\"pos\""));
    assert!(err(r#"{"name": "p", "steps": [{"op": "stop", "pos": [1e9, 0]}]}"#).contains("pos"));
}

#[test]
fn a_trace_shows_inputs_outputs_skips_and_the_path() {
    let c = wf(TRACED);
    let mut host = FakeHost::default();
    let r = block_on(crate::run_with(
        &c,
        input(),
        &mut host,
        RunOptions { trace: true },
    ));
    assert_eq!(r.status, RunStatus::Completed);
    assert_eq!(r.trace.len(), 4);
    let t = &r.trace;
    assert_eq!(t[0].label, "pick");
    assert_eq!(t[0].op, "extract");
    assert_eq!(t[0].inputs[0].name, "request");
    assert!(
        t[0].inputs[0]
            .value
            .as_deref()
            .unwrap()
            .starts_with("GET /api/me")
    );
    assert_eq!(t[0].outputs[0].name, "auth");
    assert!(
        t[0].outputs[0]
            .value
            .as_deref()
            .unwrap()
            .starts_with("Bearer ")
    );
    assert_eq!(t[0].next, Some(1));
    assert!(!t[1].skipped);
    assert_eq!(t[1].inputs[0].name, "auth");
    assert!(t[2].skipped);
    assert!(t[2].outputs.is_empty());
    assert_eq!(t[3].next, None);
    assert!(t.iter().all(|s| s.elapsed_us > 0));
    // Without the option, no trace.
    let r = block_on(run(&c, input(), &mut FakeHost::default()));
    assert!(r.trace.is_empty());
}

#[test]
fn a_failing_step_carries_the_error_in_the_trace() {
    let c = wf(r#"{"name": "f", "max_sends": 0, "steps": [
      {"op": "extract", "from": "request", "header": "x-nope", "into": "v"},
      {"op": "log", "message": "{{v}}"}
    ]}"#);
    let r = block_on(crate::run_with(
        &c,
        input(),
        &mut FakeHost::default(),
        RunOptions { trace: true },
    ));
    assert!(matches!(r.status, RunStatus::Failed { .. }));
    assert_eq!(r.trace.len(), 2);
    assert!(r.trace[1].error.as_deref().unwrap().contains("not set"));
    assert_eq!(r.trace[1].inputs[0].value, None);
}

/// A host that records each checkpoint and stops at one.
#[derive(Default)]
struct Debugger {
    seen: Vec<(usize, u32, usize, Vec<String>)>,
    stop_at: Option<usize>,
}

impl Host for Debugger {
    async fn send(&mut self, _req: SendRequest) -> Result<Sent, HostError> {
        Err(HostError::Failed("no sends".into()))
    }
    async fn command(&mut self, _req: CommandRequest) -> Result<CommandDone, HostError> {
        Err(HostError::Failed("no commands".into()))
    }
    async fn checkpoint(&mut self, at: &Checkpoint<'_>) -> Control {
        self.seen.push((
            at.step,
            at.steps_run,
            at.trace.len(),
            at.vars(64).keys().cloned().collect(),
        ));
        if self.stop_at == Some(at.step) {
            Control::Stop("paused for good".into())
        } else {
            Control::Go
        }
    }
}

#[test]
fn checkpoints_come_before_every_step_and_can_stop_the_run() {
    let c = wf(TRACED);
    let mut host = Debugger::default();
    let r = block_on(crate::run_with(
        &c,
        input(),
        &mut host,
        RunOptions { trace: true },
    ));
    assert_eq!(r.status, RunStatus::Completed);
    assert_eq!(host.seen.len(), 4);
    assert_eq!(host.seen[0].0, 0);
    assert_eq!(host.seen[0].2, 0);
    assert!(!host.seen[0].3.contains(&"auth".to_string()));
    assert_eq!(host.seen[1].1, 1);
    assert!(host.seen[1].3.contains(&"auth".to_string()));
    assert_eq!(host.seen[3].2, 3);

    let mut host = Debugger {
        stop_at: Some(3),
        ..Debugger::default()
    };
    let r = block_on(crate::run_with(
        &c,
        input(),
        &mut host,
        RunOptions { trace: true },
    ));
    assert_eq!(
        r.status,
        RunStatus::Stopped {
            step: "#4".into(),
            reason: "paused for good".into()
        }
    );
    assert_eq!(r.steps_run, 3);
    assert_eq!(r.output, None);
}

#[test]
fn an_each_body_can_be_wired_elsewhere() {
    // The loop's body is step "body", not the step after the each.
    let c = wf(r#"{"name": "w", "max_sends": 0, "steps": [
      {"id": "loop", "op": "each", "items": ["a", "b"], "var": "x", "done": "end", "next": "body"},
      {"op": "log", "message": "never"},
      {"id": "body", "op": "log", "message": "{{x}}", "next": "loop"},
      {"id": "end", "op": "stop"}
    ]}"#);
    let r = block_on(run(&c, input(), &mut FakeHost::default()));
    assert_eq!(r.status, RunStatus::Completed);
    assert_eq!(r.log, vec!["body: a".to_string(), "body: b".to_string()]);
}

#[test]
fn color_steps_mark_the_input_flow_or_a_named_one() {
    let c = wf(r##"{"name":"paint","max_sends":1,"steps":[
        {"op":"color","color":"Red","if":{"var":"response.status","equals":"200"}},
        {"op":"send","request":"{{request}}","into":"r"},
        {"op":"color","color":"#00ff00","flow":"r"},
        {"op":"color","color":"none"}
    ]}"##);
    let mut host = FakeHost {
        answers: vec![ok("HTTP/1.1 404 Not Found\r\n\r\n", 77)],
        ..Default::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    let marks: Vec<(Option<i64>, &str)> = r
        .colors
        .iter()
        .map(|m| (m.flow_id, m.color.as_str()))
        .collect();
    assert_eq!(
        marks,
        [(Some(42), "red"), (Some(77), "#00ff00"), (Some(42), "none")]
    );
    // Colours run offline too: the engine applies them after the run.
    let c = wf(r#"{"name":"paint","steps":[{"op":"color","color":"blue"}]}"#);
    let r = run_offline(
        &c,
        RunInput {
            flow_id: Some(5),
            ..Default::default()
        },
    );
    assert_eq!(r.colors[0].flow_id, Some(5));

    for bad in [
        r#"{"op":"color","color":"purple"}"#,
        r##"{"op":"color","color":"#12345"}"##,
        r#"{"op":"color","color":"red","flow":"nope"}"#,
    ] {
        let text = format!(r#"{{"name":"bad","steps":[{bad}]}}"#);
        assert!(Workflow::from_json(text.as_bytes()).is_err(), "{bad}");
    }
}

/// A host with one external tool, `upper`; anything else fails.
struct Pipes(Vec<PipeRequest>);

impl Host for Pipes {
    async fn send(&mut self, _req: SendRequest) -> Result<Sent, HostError> {
        Err(HostError::Failed("no sends".into()))
    }
    async fn command(&mut self, _req: CommandRequest) -> Result<CommandDone, HostError> {
        Err(HostError::Failed("no commands".into()))
    }
    async fn pipe(&mut self, req: PipeRequest) -> Result<Result<Vec<u8>, String>, HostError> {
        let out = match req.tool.as_str() {
            "upper" => Ok(req.input.to_ascii_uppercase()),
            _ => Err("exited with exit status: 1".to_string()),
        };
        self.0.push(req);
        Ok(out)
    }
}

#[test]
fn pipe_steps_go_through_the_host_and_are_refused_by_default() {
    let c = wf(r#"{"name":"p","steps":[
        {"op":"pipe","tool":"upper","input":"{{payload}}","into":"up"},
        {"op":"pipe","tool":"nope","input":"{{payload}}","into":"x","error":"why"},
        {"op":"output","value":"{{up}}|{{why}}"}
    ]}"#);
    assert_eq!(c.def.pipes(), ["nope", "upper"]);
    assert!(!c.def.shells() && !c.def.acts());
    let input = || RunInput {
        payload: Some(b"abc".to_vec()),
        target: Some("https://a.test:443".into()),
        ..Default::default()
    };
    let mut host = Pipes(Vec::new());
    let r = run_sync(&c, input(), &mut host);
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(
        r.output.as_deref(),
        Some(&b"ABC|exited with exit status: 1"[..])
    );
    assert_eq!(host.0[0].target.as_deref(), Some("https://a.test:443"));
    // Without an error variable a failing tool fails the run, by name.
    let c2 = wf(
        r#"{"name":"p","steps":[{"op":"pipe","tool":"nope","input":"{{payload}}","into":"x"}]}"#,
    );
    let r = run_sync(&c2, input(), &mut Pipes(Vec::new()));
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("pipe nope")),
        "{r:?}"
    );
    // A host that does not allow pipes refuses them.
    let r = run_offline(&c, input());
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("pipe steps")),
        "{r:?}"
    );
    for bad in [
        r#"{"op":"pipe","tool":"","input":"a","into":"a"}"#,
        r#"{"op":"pipe","tool":"jq .a","input":"a","into":"a"}"#,
        r#"{"op":"pipe","tool":"{{payload}}","input":"a","into":"a"}"#,
        r#"{"op":"pipe","tool":"jq","input":"","into":"a"}"#,
        r#"{"op":"pipe","tool":"jq","input":"a","into":"a","error":"a"}"#,
    ] {
        let text = format!(r#"{{"name":"x","steps":[{bad}]}}"#);
        assert!(Workflow::from_json(text.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn a_connection_feeds_a_pipe_step() {
    let c = wf(r#"{"name":"p","steps":[
        {"id":"a","op":"set","var":"v","value":"abc"},
        {"id":"b","op":"pipe","tool":"upper","input":"","into":"up"},
        {"id":"c","op":"output","value":"{{up}}"}
    ],"connections":[{"from":{"step":"a","port":"value"},"to":{"step":"b","port":"input"}}]}"#);
    let r = run_sync(&c, RunInput::default(), &mut Pipes(Vec::new()));
    assert_eq!(r.output.as_deref(), Some(&b"ABC"[..]), "{r:?}");
}

/// A host that runs shell commands by echoing their input, upper-cased.
struct Shell(Vec<ShellRequest>);

impl Host for Shell {
    async fn send(&mut self, _req: SendRequest) -> Result<Sent, HostError> {
        Err(HostError::Failed("no sends".into()))
    }
    async fn command(&mut self, _req: CommandRequest) -> Result<CommandDone, HostError> {
        Err(HostError::Failed("no commands".into()))
    }
    async fn shell(&mut self, req: ShellRequest) -> Result<Result<Vec<u8>, String>, HostError> {
        let out = if req.command == "false" {
            Err("exit status 1".to_string())
        } else {
            Ok(req.input.to_ascii_uppercase())
        };
        self.0.push(req);
        Ok(out)
    }
}

#[test]
fn shell_steps_go_through_the_host_and_are_refused_by_default() {
    let c = wf(r#"{"name":"sh","steps":[
        {"op":"shell","command":"tr a-z A-Z","input":"{{payload}}","into":"up"},
        {"op":"shell","command":"false","into":"x","error":"why"},
        {"op":"output","value":"{{up}}|{{why}}"}
    ]}"#);
    assert!(c.def.shells() && !c.def.acts());
    let mut host = Shell(Vec::new());
    let r = run_sync(
        &c,
        RunInput {
            payload: Some(b"abc".to_vec()),
            ..Default::default()
        },
        &mut host,
    );
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(r.output.as_deref(), Some(&b"ABC|exit status 1"[..]));
    assert_eq!(host.0[0].command, "tr a-z A-Z");
    // A host that does not allow shell steps refuses them.
    let r = run_offline(
        &c,
        RunInput {
            payload: Some(b"abc".to_vec()),
            ..Default::default()
        },
    );
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("shell steps")),
        "{r:?}"
    );
    for bad in [
        r#"{"op":"shell","command":"echo {{payload}}","into":"a"}"#,
        r#"{"op":"shell","command":"  ","into":"a"}"#,
        r#"{"op":"shell","command":"x","into":"a","error":"a"}"#,
    ] {
        let text = format!(r#"{{"name":"bad","steps":[{bad}]}}"#);
        assert!(Workflow::from_json(text.as_bytes()).is_err(), "{bad}");
    }
}

/// A host that opens consoles, recording each request and handing back an id.
struct Console(Vec<ConsoleRequest>);

impl Host for Console {
    async fn send(&mut self, _req: SendRequest) -> Result<Sent, HostError> {
        Err(HostError::Failed("no sends".into()))
    }
    async fn command(&mut self, _req: CommandRequest) -> Result<CommandDone, HostError> {
        Err(HostError::Failed("no commands".into()))
    }
    async fn console(&mut self, req: ConsoleRequest) -> Result<u64, HostError> {
        let id = 7 + self.0.len() as u64;
        self.0.push(req);
        Ok(id)
    }
}

#[test]
fn console_argv_passes_each_value_as_one_argument() {
    // The argv form: templates are allowed in the arguments (not the program),
    // and a value lands as one whole argument — no shell, so metacharacters
    // in a flow value cannot inject a command.
    let c = wf(r#"{"name":"recon","params":{"host":null},"steps":[
        {"op":"console","args":["ping","-n","4","{{host}}"],"into":"con"},
        {"op":"output","value":"console {{con}}"}
    ]}"#);
    assert!(c.def.shells() && !c.def.acts());
    let mut host = Console(Vec::new());
    let mut params = BTreeMap::new();
    // A value a target might put in a flow, carrying shell metacharacters.
    let tricky = "evil.test; echo split && whoami";
    params.insert("host".to_string(), tricky.to_string());
    let r = run_sync(
        &c,
        RunInput {
            params,
            ..Default::default()
        },
        &mut host,
    );
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(r.output.as_deref(), Some(&b"console 7"[..]));
    let req = &host.0[0];
    assert_eq!(req.command, "", "argv form carries no shell command");
    assert_eq!(
        req.args.as_deref(),
        Some(
            &[
                "ping".to_string(),
                "-n".to_string(),
                "4".to_string(),
                tricky.to_string(),
            ][..]
        ),
        "the value is one whole argument, not split or interpreted",
    );
}

#[test]
fn console_shell_form_still_runs_a_fixed_command() {
    let c = wf(r#"{"name":"c","steps":[
        {"op":"console","command":"whoami","into":"con"}
    ]}"#);
    let mut host = Console(Vec::new());
    let r = run_sync(&c, RunInput::default(), &mut host);
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(host.0[0].command, "whoami");
    assert!(host.0[0].args.is_none());
    // A host that does not allow consoles refuses them.
    let r = run_offline(&c, RunInput::default());
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("console steps")),
        "{r:?}"
    );
}

#[test]
fn console_step_shapes_are_checked() {
    for bad in [
        // Both a command and args.
        r#"{"op":"console","command":"ping","args":["ping","x"],"into":"a"}"#,
        // A template in the program (argv[0]).
        r#"{"op":"console","args":["{{host}}","x"],"into":"a"}"#,
        // An empty program.
        r#"{"op":"console","args":["","x"],"into":"a"}"#,
        // Neither a command nor args.
        r#"{"op":"console","into":"a"}"#,
        // A fixed command with a template.
        r#"{"op":"console","command":"ping {{host}}","into":"a"}"#,
        // into and error the same.
        r#"{"op":"console","command":"ping","into":"a","error":"a"}"#,
    ] {
        let text = format!(r#"{{"name":"bad","params":{{"host":null}},"steps":[{bad}]}}"#);
        assert!(Workflow::from_json(text.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn javascript_steps_compute_from_variables_and_input() {
    let c = wf(r#"{"name":"js","steps":[
        {"op":"set","var":"n","value":"20"},
        {"op":"javascript","code":"String(Number(vars.n) + input.length)","input":"{{payload}}","into":"sum"},
        {"op":"javascript","code":"({sum: Number(vars.sum)})","into":"obj"},
        {"op":"javascript","code":"null","into":"gone"},
        {"op":"javascript","code":"throw new Error('boom')","into":"x","error":"why"},
        {"op":"output","value":"{{sum}} {{obj}} {{why}}"}
    ]}"#);
    let r = run_offline(
        &c,
        RunInput {
            payload: Some(b"abcd".to_vec()),
            ..Default::default()
        },
    );
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    let out = String::from_utf8(r.output.expect("output")).expect("text");
    assert!(out.starts_with("24 {\"sum\":24} "), "{out}");
    assert!(out.contains("boom"), "{out}");
    assert!(!r.vars.contains_key("gone"));

    // An exception without an error variable fails the run.
    let c = wf(r#"{"name":"js","steps":[{"op":"javascript","code":"nope()","into":"x"}]}"#);
    let r = run_offline(&c, RunInput::default());
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.starts_with("javascript:")),
        "{r:?}"
    );
    // Syntax is checked when the workflow is.
    assert!(
        err(r#"{"name":"js","steps":[{"op":"javascript","code":"let = ;","into":"x"}]}"#)
            .contains("javascript step")
    );
}

#[test]
fn read_steps_hand_findings_and_endpoints_on_without_acting() {
    let c = wf(r#"{"name":"triage","steps":[
        {"op":"findings","params":"{\"host\":\"app.test\",\"tiers\":[\"confirmed\"]}","into":"f"},
        {"op":"each","id":"loop","list":"{{f.ids}}","var":"id","done":"ep"},
        {"op":"log","message":"finding {{id}}","next":"loop"},
        {"op":"endpoints","id":"ep","params":"{\"host\":\"app.test\"}","into":"e"},
        {"op":"output","value":"{{f.count}} {{f.findings.0.check}} {{e.endpoints.0.method}} {{e.flows}}"}
    ]}"#);
    assert!(!c.def.acts(), "reads are not actions");
    let mut host = FakeHost {
        read_answers: vec![
            Ok(serde_json::json!({
                "count": 2, "ids": [7, 8],
                "findings": [{"id": 7, "check": "active/xss-reflected"}]
            })
            .to_string()),
            Ok(serde_json::json!({
                "count": 1, "flows": [3],
                "endpoints": [{"method": "GET", "url": "https://app.test/a"}]
            })
            .to_string()),
        ],
        ..Default::default()
    };
    let r = block_on(run(&c, RunInput::default(), &mut host));
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(host.reads[0].what, "findings");
    assert_eq!(
        host.reads[0].params,
        r#"{"host":"app.test","tiers":["confirmed"]}"#
    );
    assert_eq!(host.reads[1].what, "endpoints");
    assert!(
        r.log.iter().any(|l| l.ends_with("finding 8")),
        "{:?}",
        r.log
    );
    assert_eq!(
        r.output.as_deref(),
        Some(&b"2 active/xss-reflected GET 3"[..])
    );

    // A read the host cannot answer fails the run; offline runs refuse reads.
    let c = wf(r#"{"name":"bad","steps":[{"op":"findings","into":"f"}]}"#);
    let mut host = FakeHost {
        read_answers: vec![Err(HostError::Failed("bad filter".into()))],
        ..Default::default()
    };
    let r = block_on(run(&c, RunInput::default(), &mut host));
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("findings: bad filter")),
        "{r:?}"
    );
    let r = run_offline(&c, RunInput::default());
    assert!(matches!(r.status, RunStatus::Failed { .. }), "{r:?}");
    // New job tools compile when the policy lists them.
    let c = wf(r#"{"name":"more","max_sends":10,
        "policy":{"tools":["fuzz","template_scan","smuggle","api_authz"]},
        "steps":[{"op":"job","tool":"fuzz","into":"a"},{"op":"job","tool":"template_scan","into":"b"},
                 {"op":"job","tool":"smuggle","into":"c"},{"op":"job","tool":"api_authz","into":"d"}]}"#);
    assert_eq!(c.def.tools().len(), 4);
}

#[test]
fn finding_steps_carry_evidence_and_hand_the_record_on() {
    let c = wf(r#"{"name":"ev","max_sends":1,"steps":[
        {"op":"send","request":"{{request}}","into":"reply"},
        {"op":"finding","check":"open","title":"Open admin","flow":"reply",
         "flows":"[7, 42, 43]","screenshot":"reply","verified":"confirmed",
         "steps":["Open {{target}}/admin","See the user list"],
         "reproduction":"{\"kind\":{\"kind\":\"generic\"}}","into":"f"},
        {"op":"finding","check":"open","title":"Open admin again","mode":"update"},
        {"op":"output","value":"{{f.id}} {{f.tier}}"}
    ]}"#);
    let mut host = FakeHost {
        answers: vec![ok("HTTP/1.1 200 OK\r\n\r\nusers", 7)],
        records: true,
        ..Default::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(r.output.as_deref(), Some(&b"100 confirmed"[..]));
    let f = &host.findings[0];
    assert_eq!(f.mode, FindingMode::Upsert);
    assert_eq!(f.flow_id, Some(7));
    assert_eq!(f.flows, [7, 42, 43]);
    assert_eq!(f.screenshot_flow, Some(7));
    assert_eq!(f.verified.as_deref(), Some("confirmed"));
    assert_eq!(
        f.steps,
        ["Open https://app.test/admin", "See the user list"]
    );
    assert!(f.reproduction.as_deref().unwrap().contains("generic"));
    assert_eq!(r.findings[0].recorded, Some(100));
    assert_eq!(r.findings[0].attachments, [9]);
    assert_eq!(host.findings[1].mode, FindingMode::Update);

    // An update of a finding that does not exist fails the step.
    let c =
        wf(r#"{"name":"up","steps":[{"op":"finding","check":"x","title":"t","mode":"update"}]}"#);
    let mut host = FakeHost {
        records: true,
        ..Default::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("finding: no finding to update")),
        "{r:?}"
    );
    assert!(r.findings.is_empty(), "{r:?}");

    // A host that does not record keeps them for the end of the run.
    let c = wf(r#"{"name":"later","steps":[{"op":"finding","check":"x","title":"t"}]}"#);
    let r = run_with(&c, input(), &mut FakeHost::default());
    assert_eq!(r.findings.len(), 1);
    assert_eq!(r.findings[0].recorded, None);

    // A screenshot names a message variable holding a flow.
    let c = wf(r#"{"name":"shot","steps":[
        {"op":"set","var":"x","value":"text"},
        {"op":"finding","check":"x","title":"t","screenshot":"x"}]}"#);
    let r = run_with(&c, input(), &mut FakeHost::default());
    assert!(
        matches!(&r.status, RunStatus::Failed { error, .. } if error.contains("holds no flow")),
        "{r:?}"
    );
}

#[test]
fn finding_evidence_fields_are_checked() {
    assert!(
        err(
            r#"{"name":"a","steps":[{"op":"finding","check":"x","title":"t","screenshot":"nope"}]}"#
        )
        .contains("nope"),
    );
    assert!(
        err(r#"{"name":"a","steps":[{"op":"finding","check":"x","title":"t","mode":"replace"}]}"#)
            .contains("replace"),
    );
    let many = (0..51)
        .map(|i| format!("\"s{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        err(&format!(
            r#"{{"name":"a","steps":[{{"op":"finding","check":"x","title":"t","steps":[{many}]}}]}}"#
        ))
        .contains("steps"),
    );
}

#[test]
fn menu_entries_are_checked() {
    let with = |menu: &str| {
        Workflow::from_json(
            format!(
                r#"{{"name": "m", "max_sends": 0, "menu": {menu}, "steps": [{{"op": "stop"}}]}}"#
            )
            .as_bytes(),
        )
        .and_then(|w| w.compile().map(|_| w))
    };
    let w = with(r#"{"label": "Look", "on": ["request", "finding"]}"#).unwrap();
    assert_eq!(
        w.menu.unwrap().on,
        vec![MenuTarget::Request, MenuTarget::Finding]
    );
    assert!(with(r#"{"on": ["result"]}"#).is_ok());
    // A `/`-separated path label is allowed (clients nest it into submenus).
    let p = with(r#"{"label": "Recon/DNS lookup", "on": ["request"]}"#).unwrap();
    assert_eq!(p.menu.unwrap().label.as_deref(), Some("Recon/DNS lookup"));
    assert!(with(r#"{"label": "Infra/HTTP/Smuggling", "on": ["request"]}"#).is_ok());
    for bad in [
        r#"{"on": []}"#,
        r#"{"on": ["request", "request"]}"#,
        r#"{"on": ["elsewhere"]}"#,
        r#"{"label": " ", "on": ["request"]}"#,
        r#"{"label": "a\nb", "on": ["request"]}"#,
        r#"{"on": ["request"], "extra": 1}"#,
        // Empty path segments (leading, trailing or doubled slash).
        r#"{"label": "Recon/", "on": ["request"]}"#,
        r#"{"label": "/Recon", "on": ["request"]}"#,
        r#"{"label": "A//B", "on": ["request"]}"#,
    ] {
        assert!(with(bad).is_err(), "{bad}");
    }
}

// --- Typed data-flow connections (DP1) -------------------------------------

/// A scalar wire lowers to a `{{var}}` template and feeds the sink at run time.
#[test]
fn a_scalar_connection_lowers_to_a_template_and_runs() {
    let c = wf(r#"{
      "name": "wire", "max_sends": 0,
      "steps": [
        {"id": "a", "op": "set", "var": "u", "value": "ok"},
        {"id": "b", "op": "output", "value": ""}
      ],
      "connections": [
        {"from": {"step": "a", "port": "value"}, "to": {"step": "b", "port": "value"}}
      ]
    }"#);
    let r = run_offline(&c, input());
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(r.output.as_deref(), Some(b"ok".as_slice()));
}

/// A list output into a scalar input is refused and points at `each`.
#[test]
fn a_list_into_a_scalar_asks_for_an_each() {
    let msg = err(r#"{
      "name": "fan", "max_sends": 0,
      "steps": [
        {"id": "src", "op": "endpoints", "into": "eps"},
        {"id": "enc", "op": "codec", "into": "x", "ops": ["base64"], "input": ""}
      ],
      "connections": [
        {"from": {"step": "src", "port": "urls"}, "to": {"step": "enc", "port": "input"}}
      ]
    }"#);
    assert!(msg.contains("each"), "{msg}");
    assert!(msg.contains("list<url>"), "{msg}");
}

/// An `each` between a list source and a scalar sink type-checks: the list's
/// element type flows to `each.item`, which feeds the scalar input.
#[test]
fn an_each_fans_a_list_out_to_a_scalar() {
    let c = wf(r#"{
      "name": "fan-ok", "max_sends": 0,
      "steps": [
        {"id": "src", "op": "endpoints", "into": "eps"},
        {"id": "loop", "op": "each", "var": "u", "done": "end", "next": "body"},
        {"id": "body", "op": "codec", "into": "enc", "ops": ["base64"], "input": ""},
        {"id": "end", "op": "stop"}
      ],
      "connections": [
        {"from": {"step": "src", "port": "urls"}, "to": {"step": "loop", "port": "list"}},
        {"from": {"step": "loop", "port": "item"}, "to": {"step": "body", "port": "input"}}
      ]
    }"#);
    // The lowering reached both sinks: each.list and body.input were wired.
    assert_eq!(c.def.connections.len(), 2);
}

/// A field that is both hand-set and wired is a compile error.
#[test]
fn a_field_wired_and_hand_set_is_refused() {
    let msg = err(r#"{
      "name": "clash", "max_sends": 0,
      "steps": [
        {"id": "a", "op": "set", "var": "u", "value": "ok"},
        {"id": "b", "op": "codec", "into": "x", "ops": ["base64"], "input": "hello"}
      ],
      "connections": [
        {"from": {"step": "a", "port": "value"}, "to": {"step": "b", "port": "input"}}
      ]
    }"#);
    assert!(msg.contains("already set"), "{msg}");
}

/// Two wires into one input are refused (the second finds the field taken).
#[test]
fn two_wires_into_one_input_are_refused() {
    let msg = err(r#"{
      "name": "double", "max_sends": 0,
      "steps": [
        {"id": "a", "op": "set", "var": "u", "value": "a"},
        {"id": "b", "op": "set", "var": "v", "value": "b"},
        {"id": "c", "op": "codec", "into": "x", "ops": ["base64"], "input": ""}
      ],
      "connections": [
        {"from": {"step": "a", "port": "value"}, "to": {"step": "c", "port": "input"}},
        {"from": {"step": "b", "port": "value"}, "to": {"step": "c", "port": "input"}}
      ]
    }"#);
    assert!(msg.contains("already set"), "{msg}");
}

/// Unknown steps and ports on a connection are named.
#[test]
fn unknown_connection_ends_are_named() {
    let base = r#"{
      "name": "bad", "max_sends": 0,
      "steps": [
        {"id": "a", "op": "set", "var": "u", "value": "ok"},
        {"id": "b", "op": "output", "value": ""}
      ],
      "connections": [CONN]
    }"#;
    let with = |conn: &str| err(&base.replace("CONN", conn));
    assert!(
        with(r#"{"from":{"step":"nope","port":"value"},"to":{"step":"b","port":"value"}}"#)
            .contains("unknown step"),
    );
    assert!(
        with(r#"{"from":{"step":"a","port":"value"},"to":{"step":"nope","port":"value"}}"#)
            .contains("unknown step"),
    );
    assert!(
        with(r#"{"from":{"step":"a","port":"nope"},"to":{"step":"b","port":"value"}}"#)
            .contains("output port"),
    );
    assert!(
        with(r#"{"from":{"step":"a","port":"value"},"to":{"step":"b","port":"nope"}}"#)
            .contains("input port"),
    );
    assert!(
        with(r#"{"from":{"step":"a","port":"value"},"to":{"step":"a","port":"value"}}"#)
            .contains("itself"),
    );
}

/// Connections survive a JSON round trip, and an empty list is omitted.
#[test]
fn connections_round_trip_and_default_to_empty() {
    let json = r#"{
      "name": "rt", "max_sends": 0,
      "steps": [
        {"id": "a", "op": "set", "var": "u", "value": "ok"},
        {"id": "b", "op": "output", "value": ""}
      ],
      "connections": [
        {"from": {"step": "a", "port": "value"}, "to": {"step": "b", "port": "value"}}
      ]
    }"#;
    let w = Workflow::from_json(json.as_bytes()).expect("compiles");
    assert_eq!(w.connections.len(), 1);
    let out = serde_json::to_vec(&w).expect("serialize");
    let again = Workflow::from_json(&out).expect("round trip");
    assert_eq!(w, again);

    // A workflow with no connections omits the field entirely.
    let plain = Workflow::from_json(
        br#"{"name":"plain","max_sends":0,"steps":[{"op":"output","value":"x"}]}"#,
    )
    .expect("compiles");
    assert!(plain.connections.is_empty());
    let text = serde_json::to_string(&plain).expect("serialize");
    assert!(!text.contains("connections"), "{text}");
}

/// The port type lattice: refinements assign to their base, lists are
/// covariant, json is the top, and scalars never widen to lists.
#[test]
fn the_type_lattice_is_one_directional() {
    use ports::PortType::{Endpoints, Flow, Host, Json, List, Number, String as Str, Url};
    assert!(Url.assignable(&Str));
    assert!(Host.assignable(&Str));
    assert!(Flow.assignable(&Number));
    assert!(Url.assignable(&Json));
    assert!(Endpoints.assignable(&PortType::list_json()));
    assert!(List(Box::new(Url)).assignable(&List(Box::new(Str))));
    // Not the other way, and not list into scalar.
    assert!(!Str.assignable(&Url));
    assert!(!Number.assignable(&Flow));
    assert!(!Endpoints.assignable(&Str));
    assert!(PortType::list_json().assignable(&Json));
    assert_eq!(Url.as_str(), "url");
    assert_eq!(PortType::list_json().as_str(), "list<json>");
}

/// The catalogue names every op kind exactly once, and a known op's ports are
/// the ones a client expects to wire.
#[test]
fn the_catalogue_lists_every_op_with_its_ports() {
    let cat = ports::catalogue();
    // One entry per op kind, each name unique.
    let names: std::collections::BTreeSet<&str> = cat.iter().map(|o| o.op).collect();
    assert_eq!(names.len(), cat.len(), "duplicate op in the catalogue");
    for want in [
        "set",
        "extract",
        "codec",
        "replace",
        "branch",
        "send",
        "command",
        "job",
        "findings",
        "endpoints",
        "finding",
        "each",
        "color",
        "shell",
        "pipe",
        "console",
        "javascript",
        "log",
        "output",
        "stop",
    ] {
        assert!(names.contains(want), "catalogue is missing {want:?}");
    }
    assert_eq!(names.len(), 20, "a new op needs a catalogue sample");

    // A discover job's outputs carry the typed endpoint list a scanner reads.
    let job = cat.iter().find(|o| o.op == "job").unwrap();
    assert!(
        job.outputs
            .iter()
            .any(|p| p.name == "endpoints" && p.ty == "endpoints"),
        "{job:?}"
    );
    // active_scan is a job step, so a send step's target is the scalar url input.
    let send = cat.iter().find(|o| o.op == "send").unwrap();
    assert!(
        send.inputs
            .iter()
            .any(|p| p.name == "target" && p.ty == "url"),
        "{send:?}"
    );
    // Stop has neither ports.
    let stop = cat.iter().find(|o| o.op == "stop").unwrap();
    assert!(stop.inputs.is_empty() && stop.outputs.is_empty());
}

/// The type lattice the catalogue ships agrees with `assignable`: `endpoints`
/// feeds `list<json>` and `json`, a scalar never feeds a list.
#[test]
fn the_catalogue_type_lattice_matches_assignability() {
    let lat = ports::type_lattice();
    let row = |t: &str| lat.iter().find(|r| r.ty == t).expect("type in lattice");
    let ep = row("endpoints");
    assert!(ep.assignable_to.contains(&"list<json>".to_string()));
    assert!(ep.assignable_to.contains(&"json".to_string()));
    assert!(ep.assignable_to.contains(&"endpoints".to_string()));
    // url widens to string and json, never the other way.
    assert!(row("url").assignable_to.contains(&"string".to_string()));
    assert!(!row("string").assignable_to.contains(&"url".to_string()));
    // json is the top type.
    assert!(row("json").assignable_to == vec!["json".to_string()]);
}

fn origins(list: &[&str]) -> run::Origins {
    list.iter().map(|h| h.to_string()).collect()
}

#[test]
fn a_request_knows_whose_answers_it_is_made_from() {
    let c = wf(r#"{"name":"x","max_sends":5,"steps":[
        {"op":"send","target":"https://login.test","request":"GET / HTTP/1.1\r\n\r\n","into":"page"},
        {"op":"extract","from":"page","json":"user.name","into":"name"},
        {"op":"set","var":"text","value":"hello {{name}}"},
        {"op":"set","var":"fixed","value":"hello"},
        {"op":"send","target":"https://app.test","request":"GET /?q={{text}} HTTP/1.1\r\n\r\n","into":"b"},
        {"op":"send","target":"https://app.test","request":"GET /?q={{fixed}} HTTP/1.1\r\n\r\n","into":"c"},
        {"op":"set","var":"text","value":"{{fixed}}"},
        {"op":"send","target":"https://app.test","request":"GET /?q={{text}} HTTP/1.1\r\n\r\n","into":"d"}
    ]}"#);
    let mut host = FakeHost {
        answers: (1..=4).map(|n| ok(RESP, n)).collect(),
        ..FakeHost::default()
    };
    let r = run_with(&c, RunInput::default(), &mut host);
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    let from: Vec<&run::Origins> = host.sent.iter().map(|s| &s.origins).collect();
    assert_eq!(from[0], &origins(&[]));
    assert_eq!(from[1], &origins(&["login.test"]));
    assert_eq!(from[2], &origins(&[]), "fixed text is nobody's");
    assert_eq!(from[3], &origins(&[]), "a new value has a new history");
}

#[test]
fn list_items_keep_the_history_of_their_list() {
    let c = wf(r#"{"name":"x","max_sends":5,"steps":[
        {"op":"each","id":"loop","list":"{{response.header.content-type}}","var":"item","done":"end"},
        {"id":"go","op":"send","target":"https://app.test","request":"GET /{{item}} HTTP/1.1\r\n\r\n","into":"b","next":"loop"},
        {"id":"end","op":"stop"}
    ]}"#);
    let mut host = FakeHost {
        answers: (1..=2).map(|n| ok(RESP, n)).collect(),
        ..FakeHost::default()
    };
    let r = run_with(&c, input(), &mut host);
    assert_eq!(r.status, RunStatus::Completed, "{r:?}");
    assert_eq!(host.sent.len(), 1);
    for s in &host.sent {
        assert_eq!(s.origins, origins(&["app.test"]));
    }
}
