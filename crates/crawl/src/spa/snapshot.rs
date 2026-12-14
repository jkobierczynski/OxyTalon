//! What the collector script reports about a page, and the steps the
//! crawler takes on one.

use serde::{Deserialize, Serialize};

/// A page as the collector saw it.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct Snapshot {
    pub url: String,
    pub title: String,
    pub elements: Vec<Element>,
    pub forms: Vec<FormInfo>,
    /// Tag names down the tree with their depth, comma-separated: the
    /// page's structure without its text.
    pub shape: String,
}

/// What kind of thing an element is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ElementKind {
    /// `<a href>` to a URL.
    Link,
    /// A client-side route (`#/x`, `routerLink`, `data-href`).
    Route,
    Button,
    /// A menu item, tab or option.
    Menu,
    /// Anything else that looks clickable (handler attribute, pointer cursor).
    #[default]
    Clickable,
}

/// Something that can be clicked.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct Element {
    pub selector: String,
    pub tag: String,
    pub kind: ElementKind,
    pub role: String,
    pub text: String,
    /// The link target, absolute for `<a>` (as the browser resolved it).
    pub href: Option<String>,
    pub id: String,
    pub name: String,
    pub visible: bool,
    pub disabled: bool,
}

/// A form and its fields.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct FormInfo {
    pub selector: String,
    /// Lower case (`get`, `post`, `dialog`).
    pub method: String,
    /// Absolute.
    pub action: String,
    pub fields: Vec<Field>,
    /// The submit button, if the form has one.
    pub submit: Option<String>,
    pub submit_text: String,
    pub id: String,
    pub name: String,
}

/// One input, select or textarea of a form.
#[derive(Debug, Clone, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct Field {
    pub selector: String,
    pub tag: String,
    /// Lower case: `text`, `email`, `password`, `checkbox`, `select`, `textarea`, ...
    pub input_type: String,
    pub name: String,
    pub id: String,
    pub required: bool,
    /// The value it has now (never read for passwords).
    pub value: String,
    pub placeholder: String,
    pub autocomplete: String,
    /// A select's option values.
    pub options: Vec<String>,
    pub min: String,
    pub visible: bool,
}

/// One step on a page. A path of steps from a seed reproduces a state.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Action {
    /// Load a URL in the page.
    Navigate { url: String },
    /// Click the element `selector` finds; `text` is what it showed, to
    /// check a replay clicks the same thing.
    Click { selector: String, text: String },
    /// Fill a form's fields and submit it.
    Submit {
        form: String,
        fills: Vec<Fill>,
        /// The submit button to click; `None`: the form is submitted.
        button: Option<String>,
    },
}

/// One field set before a submit.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub struct Fill {
    pub selector: String,
    pub value: FillValue,
}

/// What a field gets.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FillValue {
    Text(String),
    /// Checkbox or radio button ticked.
    Check,
    /// A select's option, by value.
    Select(String),
}

impl Action {
    /// One line for reports and flow labels.
    pub fn label(&self) -> String {
        match self {
            Action::Navigate { url } => format!("navigate {url}"),
            Action::Click { text, selector } => {
                if text.is_empty() {
                    format!("click {selector}")
                } else {
                    format!("click \"{}\"", cut(text, 60))
                }
            }
            Action::Submit { form, fills, .. } => {
                format!("submit {form} ({} fields)", fills.len())
            }
        }
    }
}

pub(crate) fn cut(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n).collect();
        t.push('…');
        t
    }
}
