//! `oxytalon ext settings`: what an extension asks a person to fill in.

use oxytalon_api::Client;
use oxytalon_model::Error;
use serde_json::{Map, Value, json};

use super::plain;
use super::registry::{reply, req, rows, s};
use crate::{Output, st};

/// What the command line asks to change.
#[derive(Debug, Default)]
pub(super) struct Change {
    /// `NAME=VALUE`; a list takes one per line of it.
    pub set: Vec<String>,
    pub unset: Vec<String>,
    /// A secret's name and value.
    pub secret: Option<(String, String)>,
}

impl Change {
    fn is_empty(&self) -> bool {
        self.set.is_empty() && self.unset.is_empty() && self.secret.is_none()
    }
}

/// `text` as a value of a setting of type `kind`; the daemon checks the
/// rest.
fn value(name: &str, kind: &str, text: &str) -> Result<Value, Error> {
    let wrong = |what: &str| Error::invalid(format!("setting {name}: {what}, not {text:?}"));
    match kind {
        "integer" => text
            .parse::<i64>()
            .map(Value::from)
            .map_err(|_| wrong("a whole number")),
        "switch" => match text {
            "on" | "true" => Ok(json!(true)),
            "off" | "false" => Ok(json!(false)),
            _ => Err(wrong("on or off")),
        },
        _ => Ok(json!(text)),
    }
}

/// The `values` to send for `change`, given the settings there are.
fn values(settings: &[Value], change: &Change) -> Result<Map<String, Value>, Error> {
    let kind = |name: &str| {
        settings
            .iter()
            .find(|x| x["name"] == name)
            .map_or("", |x| s(&x["type"]))
    };
    let mut out = Map::new();
    let twice = |name: &str| Error::invalid(format!("setting {name} is given twice"));
    for pair in &change.set {
        let (name, text) = pair
            .split_once('=')
            .ok_or_else(|| Error::invalid("--set takes NAME=VALUE"))?;
        match kind(name) {
            "secret" => {
                return Err(Error::invalid(format!(
                    "{name} is a secret, and a command line is not: use --secret {name} with \
                     --from-env VAR or --stdin"
                )));
            }
            "list" => {
                let list = out.entry(name).or_insert_with(|| json!([]));
                if let Some(l) = list.as_array_mut() {
                    l.push(json!(text));
                }
            }
            k => {
                if out.insert(name.into(), value(name, k, text)?).is_some() {
                    return Err(twice(name));
                }
            }
        }
    }
    let rest = change.unset.iter().map(|n| (n, Value::Null)).chain(
        change
            .secret
            .iter()
            .map(|(n, v)| (n, Value::from(v.as_str()))),
    );
    for (name, v) in rest {
        if !v.is_null() && kind(name) != "secret" {
            return Err(Error::invalid(format!(
                "{name} is not a secret; use --set {name}=VALUE"
            )));
        }
        if out.insert(name.clone(), v).is_some() {
            return Err(twice(name));
        }
    }
    Ok(out)
}

fn setting_text(x: &Value) -> String {
    let secret = x["type"] == "secret";
    let now = match (&x["value"], x["set"] == true) {
        (_, true) if secret => "set (never shown)".into(),
        (Value::Null, _) => "not set".into(),
        (v, set) => format!("{v}{}", if set { "" } else { " (default)" }),
    };
    let mut l = format!(
        "{:<20} {:<8} {now}{}\n  {}",
        s(&x["name"]),
        s(&x["type"]),
        if x["needed"] == true {
            "  NEEDS A VALUE"
        } else {
            ""
        },
        s(&x["title"]),
    );
    if let Some(d) = x["description"].as_str().filter(|d| !d.is_empty()) {
        l += &format!(": {d}");
    }
    let options: Vec<&str> = rows(&x["options"]).iter().map(s).collect();
    if !options.is_empty() {
        l += &format!("\n  one of: {}", options.join(", "));
    }
    if let Some(n) = x["note"].as_str() {
        l += &format!("\n  {n}");
    }
    l
}

/// The settings a review lists.
pub(super) fn review_lines(settings: &Value) -> Vec<String> {
    rows(settings)
        .iter()
        .map(|x| {
            format!(
                "  setting {} ({}{}): {}",
                s(&x["name"]),
                s(&x["type"]),
                if x["required"] == true {
                    ", asks to be filled in"
                } else {
                    ""
                },
                s(&x["title"]),
            )
        })
        .collect()
}

/// Show the settings of extension `id`, after `change`.
pub(super) async fn run(
    id: &str,
    change: Change,
    c: &mut Client,
    out: &Output,
) -> Result<(), Error> {
    let r = c.get_extension_settings(req(&json!({ "id": id }))).await;
    let mut v = reply(r.map_err(st)?)?;
    if !change.is_empty() {
        let r = json!({
            "id": id, "values": values(rows(&v["settings"]), &change)?, "sha256": v["sha256"],
        });
        v = reply(c.set_extension_settings(req(&r)).await.map_err(st)?)?;
    }
    out.ok(&v, || {
        let l: Vec<String> = rows(&v["settings"]).iter().map(setting_text).collect();
        if l.is_empty() {
            format!("{id} has no settings")
        } else {
            plain(&l.join("\n"))
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_follow_the_declared_types_and_secrets_stay_off_the_command_line() {
        let settings = [
            json!({"name": "path", "type": "text"}),
            json!({"name": "n", "type": "integer"}),
            json!({"name": "on", "type": "switch"}),
            json!({"name": "words", "type": "list"}),
            json!({"name": "key", "type": "secret"}),
        ];
        let set = |l: &[&str]| Change {
            set: l.iter().map(|x| x.to_string()).collect(),
            ..Default::default()
        };
        let v = values(
            &settings,
            &set(&["path=a=b", "n=5", "on=off", "words=x", "words=y z"]),
        );
        assert_eq!(
            Value::Object(v.unwrap()),
            json!({"path": "a=b", "n": 5, "on": false, "words": ["x", "y z"]})
        );
        for bad in [&["path"][..], &["n=x"], &["on=1"], &["path=a", "path=b"]] {
            assert!(values(&settings, &set(bad)).is_err(), "{bad:?}");
        }
        let e = values(&settings, &set(&["key=hunter2"])).unwrap_err();
        assert!(!e.message.contains("hunter2"), "{e}");
        let mut c = Change {
            unset: vec!["path".into()],
            secret: Some(("key".into(), "hunter2".into())),
            ..Default::default()
        };
        assert_eq!(
            Value::Object(values(&settings, &c).unwrap()),
            json!({"path": null, "key": "hunter2"})
        );
        c.secret = Some(("path".into(), "x".into()));
        assert!(values(&settings, &c).is_err());
    }
}
