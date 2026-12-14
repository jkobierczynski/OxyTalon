//! Values the browser crawler types into forms.
//!
//! A configured value for the field's name wins; otherwise the value comes
//! from the input type, then from hints in the name, id, placeholder and
//! `autocomplete`. Password fields are only filled with a configured value:
//! without one the form is skipped (a login form the crawler cannot sign in
//! with is not worth a request).

use serde::{Deserialize, Serialize};

use super::snapshot::{Field, Fill, FillValue, FormInfo};

/// A value for fields whose name (or id) contains `name`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FormValue {
    /// Lower case, matched as a substring of the field's name or id.
    pub name: String,
    pub value: String,
}

/// Why a form was not filled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unfillable {
    /// A required password field with no configured value.
    Password(String),
    /// A required file upload.
    File(String),
}

/// The fills for `form`, or why it cannot be filled.
pub fn fills(form: &FormInfo, values: &[FormValue]) -> Result<Vec<Fill>, Unfillable> {
    let mut out = Vec::new();
    let mut radios_done: Vec<&str> = Vec::new();
    for f in &form.fields {
        let ty = f.input_type.as_str();
        if ty == "hidden" || (!f.visible && ty != "select") {
            continue;
        }
        if let Some(v) = configured(f, values) {
            out.push(fill(f, v));
            continue;
        }
        let value = match ty {
            "password" => {
                if f.required {
                    return Err(Unfillable::Password(f.name.clone()));
                }
                continue;
            }
            "file" => {
                if f.required {
                    return Err(Unfillable::File(f.name.clone()));
                }
                continue;
            }
            "checkbox" => FillValue::Check,
            "radio" => {
                if radios_done.contains(&f.name.as_str()) {
                    continue;
                }
                radios_done.push(&f.name);
                FillValue::Check
            }
            "select" => match f.options.iter().find(|o| !o.is_empty()) {
                Some(o) => FillValue::Select(o.clone()),
                None => continue,
            },
            _ => {
                if !f.value.is_empty() {
                    // Keep what the page put there.
                    continue;
                }
                FillValue::Text(text_value(f))
            }
        };
        out.push(Fill {
            selector: f.selector.clone(),
            value,
        });
    }
    Ok(out)
}

fn configured<'a>(f: &Field, values: &'a [FormValue]) -> Option<&'a str> {
    let name = f.name.to_lowercase();
    let id = f.id.to_lowercase();
    values
        .iter()
        .find(|v| {
            !v.name.is_empty()
                && (name.contains(&v.name.to_lowercase()) || id.contains(&v.name.to_lowercase()))
        })
        .map(|v| v.value.as_str())
}

fn fill(f: &Field, v: &str) -> Fill {
    let value = match f.input_type.as_str() {
        "select" => FillValue::Select(v.to_string()),
        "checkbox" | "radio" => FillValue::Check,
        _ => FillValue::Text(v.to_string()),
    };
    Fill {
        selector: f.selector.clone(),
        value,
    }
}

/// A plausible value for a text-like field.
pub fn text_value(f: &Field) -> String {
    match f.input_type.as_str() {
        "email" => return "oxytalon@example.com".into(),
        "tel" => return "5555550100".into(),
        "url" => return "https://example.com/".into(),
        "number" | "range" => {
            return if f.min.parse::<f64>().is_ok() {
                f.min.clone()
            } else {
                "1".into()
            };
        }
        "date" => return "2026-01-15".into(),
        "datetime-local" => return "2026-01-15T10:00".into(),
        "time" => return "10:00".into(),
        "month" => return "2026-01".into(),
        "week" => return "2026-W03".into(),
        "color" => return "#336699".into(),
        "search" => return "test".into(),
        _ => {}
    }
    let hint = format!("{} {} {} {}", f.name, f.id, f.placeholder, f.autocomplete).to_lowercase();
    let has = |w: &str| hint.contains(w);
    if has("mail") {
        "oxytalon@example.com".into()
    } else if has("phone") || has("mobile") || has("tel") {
        "5555550100".into()
    } else if has("zip") || has("postal") || has("postcode") {
        "10001".into()
    } else if has("url") || has("website") || has("homepage") {
        "https://example.com/".into()
    } else if has("first") || has("given") {
        "Ada".into()
    } else if has("last") || has("family") || has("surname") {
        "Lovelace".into()
    } else if has("user") || has("login") || has("nick") {
        "oxytalon".into()
    } else if has("name") {
        "Ada Lovelace".into()
    } else if has("city") || has("town") {
        "Brussels".into()
    } else if has("country") {
        "BE".into()
    } else if has("address") || has("street") {
        "1 Test Street".into()
    } else if has("age") || has("qty") || has("quantity") || has("amount") || has("count") {
        "1".into()
    } else if has("search") || has("query") || hint.split_whitespace().any(|w| w == "q") {
        "test".into()
    } else if f.input_type == "textarea" {
        "OxyTalon crawler test".into()
    } else {
        "oxytalon".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(ty: &str, name: &str) -> Field {
        Field {
            selector: format!("input[name=\"{name}\"]"),
            input_type: ty.into(),
            name: name.into(),
            visible: true,
            ..Field::default()
        }
    }

    fn form(fields: Vec<Field>) -> FormInfo {
        FormInfo {
            selector: "form".into(),
            method: "post".into(),
            fields,
            ..FormInfo::default()
        }
    }

    #[test]
    fn values_by_type_and_name() {
        let f = form(vec![
            field("email", "contact"),
            field("text", "user_email"),
            field("text", "zipcode"),
            field("number", "qty"),
            field("checkbox", "terms"),
            field("radio", "plan"),
            field("radio", "plan"),
            field("hidden", "csrf"),
            Field {
                options: vec!["".into(), "be".into(), "nl".into()],
                ..field("select", "country")
            },
            Field {
                value: "kept".into(),
                ..field("text", "prefilled")
            },
        ]);
        let got = fills(&f, &[]).unwrap();
        let v: Vec<(&str, &FillValue)> = got
            .iter()
            .map(|f| (f.selector.as_str(), &f.value))
            .collect();
        assert_eq!(
            v,
            vec![
                (
                    "input[name=\"contact\"]",
                    &FillValue::Text("oxytalon@example.com".into())
                ),
                (
                    "input[name=\"user_email\"]",
                    &FillValue::Text("oxytalon@example.com".into())
                ),
                ("input[name=\"zipcode\"]", &FillValue::Text("10001".into())),
                ("input[name=\"qty\"]", &FillValue::Text("1".into())),
                ("input[name=\"terms\"]", &FillValue::Check),
                ("input[name=\"plan\"]", &FillValue::Check),
                ("input[name=\"country\"]", &FillValue::Select("be".into())),
            ]
        );
    }

    #[test]
    fn passwords_need_a_configured_value() {
        let login = form(vec![
            field("text", "username"),
            Field {
                required: true,
                ..field("password", "password")
            },
        ]);
        assert_eq!(
            fills(&login, &[]),
            Err(Unfillable::Password("password".into()))
        );
        let values = [
            FormValue {
                name: "user".into(),
                value: "alice".into(),
            },
            FormValue {
                name: "pass".into(),
                value: "s3cret".into(),
            },
        ];
        let got = fills(&login, &values).unwrap();
        assert_eq!(got[0].value, FillValue::Text("alice".into()));
        assert_eq!(got[1].value, FillValue::Text("s3cret".into()));
        // An optional password field is left empty.
        let optional = form(vec![field("password", "pw"), field("text", "q")]);
        assert_eq!(fills(&optional, &[]).unwrap().len(), 1);
    }
}
