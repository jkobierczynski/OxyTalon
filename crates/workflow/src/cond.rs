//! Conditions: tests on variables, combined with `all`, `any` and `not`.
//!
//! ```json
//! {"var": "reply.status", "equals": "200"}
//! {"var": "reply.body", "matches": "(?i)sql syntax"}
//! {"all": [{"var": "jwt", "exists": true}, {"not": {"var": "jwt", "contains": "."}}]}
//! ```

use std::collections::BTreeSet;

use oxytalon_model::Error;
use regex::bytes::Regex;
use serde::{Deserialize, Serialize};

use crate::{check_ref, compile_regex};

/// Most tests in one condition, counted through `all`, `any` and `not`.
pub const MAX_TESTS: usize = 64;

/// One condition: either a combination (`all`, `any`, `not`) or one test on
/// `var`. Exactly one form is given.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all: Option<Vec<Condition>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any: Option<Vec<Condition>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not: Option<Box<Condition>>,

    /// The variable tested (`name`, `name.status`, `name.header.Location`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub var: Option<String>,
    /// The variable is set (true) or not set (false). An empty value is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exists: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starts_with: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matches: Option<String>,
    /// One of these values.
    #[serde(default, rename = "in", skip_serializing_if = "Option::is_none")]
    pub one_of: Option<Vec<String>>,
    /// The value, read as a decimal number, is greater or less than this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub greater_than: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub less_than: Option<i64>,
    /// Length in bytes is greater or less than this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub longer_than: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shorter_than: Option<usize>,
    /// Compare `equals`, `contains`, `starts_with` and `in` ignoring ASCII
    /// case.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ignore_case: bool,
}

#[derive(Debug, Clone)]
pub(crate) enum CCond {
    All(Vec<CCond>),
    Any(Vec<CCond>),
    Not(Box<CCond>),
    Test {
        var: String,
        test: CTest,
        ignore_case: bool,
    },
}

#[derive(Debug, Clone)]
pub(crate) enum CTest {
    Exists(bool),
    Equals(Vec<u8>),
    Contains(Vec<u8>),
    StartsWith(Vec<u8>),
    Matches(Regex),
    In(Vec<Vec<u8>>),
    Gt(i64),
    Lt(i64),
    Longer(usize),
    Shorter(usize),
}

impl Condition {
    pub(crate) fn compile(&self, known: &BTreeSet<String>) -> Result<CCond, Error> {
        let mut count = 0;
        self.compile_counted(known, &mut count)
    }

    fn compile_counted(&self, known: &BTreeSet<String>, count: &mut usize) -> Result<CCond, Error> {
        *count += 1;
        if *count > MAX_TESTS {
            return Err(Error::invalid(format!(
                "a condition holds at most {MAX_TESTS} tests"
            )));
        }
        let combos = [self.all.is_some(), self.any.is_some(), self.not.is_some()]
            .iter()
            .filter(|b| **b)
            .count();
        let tests = [
            self.exists.is_some(),
            self.equals.is_some(),
            self.contains.is_some(),
            self.starts_with.is_some(),
            self.matches.is_some(),
            self.one_of.is_some(),
            self.greater_than.is_some(),
            self.less_than.is_some(),
            self.longer_than.is_some(),
            self.shorter_than.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if combos + usize::from(self.var.is_some()) != 1 {
            return Err(Error::invalid(
                "a condition is one of all, any, not, or a test on var",
            ));
        }
        let list = |l: &Vec<Condition>, count: &mut usize| -> Result<Vec<CCond>, Error> {
            if l.is_empty() {
                return Err(Error::invalid("all and any need at least one condition"));
            }
            l.iter().map(|c| c.compile_counted(known, count)).collect()
        };
        if let Some(l) = &self.all {
            return no_tests(tests).and(Ok(CCond::All(list(l, count)?)));
        }
        if let Some(l) = &self.any {
            return no_tests(tests).and(Ok(CCond::Any(list(l, count)?)));
        }
        if let Some(c) = &self.not {
            return no_tests(tests).and(Ok(CCond::Not(Box::new(c.compile_counted(known, count)?))));
        }
        let var = self.var.as_ref().expect("checked above");
        check_ref(var, known)?;
        if tests != 1 {
            return Err(Error::invalid(format!(
                "a test on {var:?} needs exactly one of exists, equals, contains, starts_with, matches, in, greater_than, less_than, longer_than or shorter_than"
            )));
        }
        let b = |s: &String| s.as_bytes().to_vec();
        let test = if let Some(e) = self.exists {
            CTest::Exists(e)
        } else if let Some(s) = &self.equals {
            CTest::Equals(b(s))
        } else if let Some(s) = &self.contains {
            CTest::Contains(b(s))
        } else if let Some(s) = &self.starts_with {
            CTest::StartsWith(b(s))
        } else if let Some(s) = &self.matches {
            if self.ignore_case {
                return Err(Error::invalid(
                    "use (?i) in the regex instead of ignore_case",
                ));
            }
            CTest::Matches(compile_regex(s)?)
        } else if let Some(l) = &self.one_of {
            if l.is_empty() {
                return Err(Error::invalid("in needs at least one value"));
            }
            CTest::In(l.iter().map(b).collect())
        } else if let Some(n) = self.greater_than {
            CTest::Gt(n)
        } else if let Some(n) = self.less_than {
            CTest::Lt(n)
        } else if let Some(n) = self.longer_than {
            CTest::Longer(n)
        } else {
            CTest::Shorter(self.shorter_than.expect("one test is set"))
        };
        Ok(CCond::Test {
            var: var.clone(),
            test,
            ignore_case: self.ignore_case,
        })
    }
}

fn no_tests(tests: usize) -> Result<(), Error> {
    if tests == 0 {
        Ok(())
    } else {
        Err(Error::invalid(
            "a test (equals, contains...) needs var, not all, any or not",
        ))
    }
}

impl CCond {
    /// The references the condition reads, in order.
    pub(crate) fn refs(&self, out: &mut Vec<String>) {
        match self {
            CCond::All(l) | CCond::Any(l) => l.iter().for_each(|c| c.refs(out)),
            CCond::Not(c) => c.refs(out),
            CCond::Test { var, .. } => out.push(var.clone()),
        }
    }

    /// Evaluate with `get` resolving a variable reference to its value.
    pub(crate) fn eval(&self, get: &dyn Fn(&str) -> Option<Vec<u8>>) -> bool {
        match self {
            CCond::All(l) => l.iter().all(|c| c.eval(get)),
            CCond::Any(l) => l.iter().any(|c| c.eval(get)),
            CCond::Not(c) => !c.eval(get),
            CCond::Test {
                var,
                test,
                ignore_case,
            } => {
                let value = get(var);
                if let CTest::Exists(want) = test {
                    return value.is_some() == *want;
                }
                let Some(v) = value else {
                    return false;
                };
                let fold = |x: &[u8]| -> Vec<u8> {
                    if *ignore_case {
                        x.to_ascii_lowercase()
                    } else {
                        x.to_vec()
                    }
                };
                match test {
                    CTest::Exists(_) => unreachable!("handled above"),
                    CTest::Equals(e) => fold(&v) == fold(e),
                    CTest::Contains(e) => {
                        let (v, e) = (fold(&v), fold(e));
                        e.is_empty() || v.windows(e.len()).any(|w| w == e.as_slice())
                    }
                    CTest::StartsWith(e) => fold(&v).starts_with(&fold(e)),
                    CTest::Matches(re) => re.is_match(&v),
                    CTest::In(l) => {
                        let v = fold(&v);
                        l.iter().any(|e| fold(e) == v)
                    }
                    CTest::Gt(n) => number(&v).is_some_and(|x| x > *n),
                    CTest::Lt(n) => number(&v).is_some_and(|x| x < *n),
                    CTest::Longer(n) => v.len() > *n,
                    CTest::Shorter(n) => v.len() < *n,
                }
            }
        }
    }
}

fn number(v: &[u8]) -> Option<i64> {
    std::str::from_utf8(v).ok()?.trim().parse().ok()
}
