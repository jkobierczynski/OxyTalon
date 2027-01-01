//! The accounts for AI agents in the Project view: which other accounts of
//! the machine may use this project, what each may reach, and how to start an
//! agent there. Making an account takes administrator rights, which the app
//! does not ask for: it gives the command.

use eframe::egui::{self, RichText};
use oxytalon_accounts::plan::Os;
use oxytalon_accounts::{DEFAULT_ACCOUNT, start};
use oxytalon_api::pb;
use oxytalon_api::remote::RemoteUrl;

use super::extensions::{Pending, answer};
use super::secrets::confirm_button;
use super::team::{ONLY_LEADS, people};
use super::{App, GREEN, RED};
use crate::client::{AccountCall, Endpoint};

#[derive(Default)]
pub struct AccountsUi {
    /// As last listed, people and agents.
    pub(super) list: Option<Vec<pb::Account>>,
    listing: Pending<Vec<pb::Account>>,
    changing: Pending<pb::Account>,
    /// What the last change did, or why it or the list failed.
    pub(super) note: Option<Result<String, String>>,
    /// The account whose Remove was clicked once.
    pub(super) confirm: Option<String>,
    pub(super) team: super::team::TeamForm,
    account: String,
    name: String,
    /// Who a new agent works for; empty: the project.
    person: String,
    /// The account whose hosts are shown, by id, and the host typed.
    open: Option<String>,
    host: String,
}

/// The command that makes an account, for a terminal of this machine or, for
/// a remote project, of the daemon's.
fn setup_command(endpoint: &Endpoint, account: &str) -> String {
    let project = match endpoint {
        Endpoint::Local(p) => p.display().to_string(),
        Endpoint::Remote(r) => r.url.path.clone(),
    };
    let account = match account.trim() {
        "" => DEFAULT_ACCOUNT,
        a => a,
    };
    let quoted = |s: &str| match endpoint {
        // cmd and PowerShell both take double quotes, and no path has one.
        Endpoint::Local(_) if cfg!(windows) => {
            if s.contains([' ', '&', '(', ')', ';', '\'']) {
                format!("\"{s}\"")
            } else {
                s.to_string()
            }
        }
        _ => oxytalon_api::remote::shell_quote(s),
    };
    format!(
        "oxytalon --project {} accounts setup {}",
        quoted(&project),
        quoted(account)
    )
}

/// What an account's row says about its entrance.
pub(super) fn state(a: &pb::Account) -> (String, egui::Color32) {
    if !a.problem.is_empty() {
        return (format!("no entrance: {}", a.problem), RED);
    }
    match a.connections {
        0 => ("ready".into(), GREEN),
        1 => ("1 connection".into(), GREEN),
        n => (format!("{n} connections"), GREEN),
    }
}

impl App {
    /// Take in what was listed and changed. The Team section and the one for
    /// agents show the same list.
    pub(super) fn poll_accounts(&mut self) {
        let s = &mut self.accounts;
        if let Some(r) = answer(&mut s.listing) {
            match r {
                Ok(list) => s.list = Some(list),
                Err(e) => {
                    s.list = Some(Vec::new());
                    s.note = Some(Err(e));
                }
            }
        }
        if let Some(r) = answer(&mut s.changing) {
            if r.is_ok() {
                s.host.clear();
                s.account.clear();
                s.name.clear();
                s.team = Default::default();
            }
            s.note = Some(r.map(|a| format!("Saved: {}", a.account)));
            s.list = None;
        }
        if s.list.is_none() && s.listing.is_none() {
            s.listing = Some(self.backend.list_accounts());
        }
    }

    pub(super) fn change_accounts(&mut self, call: Option<AccountCall>) {
        if let Some(call) = call.filter(|_| self.accounts.changing.is_none()) {
            self.accounts.note = None;
            self.accounts.changing = Some(self.backend.change_account(call));
        }
    }

    pub(super) fn accounts_section(&mut self, ui: &mut egui::Ui) {
        self.poll_accounts();
        let leads = self.me().leads();
        let endpoint = self.project.clone();
        let local = endpoint
            .as_ref()
            .is_none_or(|e| e.local_project().is_some());
        let s = &mut self.accounts;
        ui.heading("Accounts for AI agents");
        ui.label(
            RichText::new(
                "An AI that can run commands as you can do all you can, whatever approvals say. Give \
                 it an account of its own on this machine: that account then uses this project over \
                 MCP and nothing else, always as an agent.",
            )
            .weak(),
        );
        // Only the account that the project belongs to can make one.
        if let Some(e) = endpoint.as_ref().filter(|e| e.entrance().is_none()) {
            let command = setup_command(e, &s.account);
            ui.horizontal_wrapped(|ui| {
                ui.label(if local {
                    "Make one, in a terminal:"
                } else {
                    "Make one, in a terminal of the daemon's machine:"
                });
                ui.label(RichText::new(&command).code());
                if ui.button("Copy").clicked() {
                    ui.ctx().copy_text(command);
                }
            });
        }
        let mut call = None;
        ui.horizontal(|ui| {
            ui.label("Account");
            ui.add(
                egui::TextEdit::singleline(&mut s.account)
                    .hint_text(DEFAULT_ACCOUNT)
                    .desired_width(crate::panes::z(120.0)),
            );
            ui.label("Agent's name");
            ui.add(
                egui::TextEdit::singleline(&mut s.name)
                    .hint_text("the same")
                    .desired_width(crate::panes::z(120.0)),
            )
            .on_hover_text("Its name in flows, approvals and the audit log");
            if let Some(list) = s.list.as_deref().filter(|l| people(l).next().is_some()) {
                ui.label("Works for");
                person_picker(ui, "agent-new-person", &mut s.person, list, true);
            }
            let typed = !s.account.trim().is_empty() && leads;
            if ui
                .add_enabled(typed, egui::Button::new("Allow"))
                .on_hover_text(
                    "Let an account that exists use this project. Setup does this too, and checks \
                     what the account can reach.",
                )
                .on_disabled_hover_text(if leads { "Name an account" } else { ONLY_LEADS })
                .clicked()
            {
                call = Some(AccountCall::Allow {
                    account: s.account.trim().into(),
                    name: s.name.trim().into(),
                    role: "agent".into(),
                    person: s.person.clone(),
                });
            }
            if ui.button("Refresh").clicked() {
                s.list = None;
                s.note = None;
            }
        });
        match s.list.as_deref() {
            None => {
                ui.label(RichText::new("Listing…").weak());
            }
            Some(list) if !list.iter().any(is_agent) => {
                ui.label(RichText::new("No agent has an account of its own here.").weak());
            }
            Some(list) => {
                egui::Grid::new("agent-accounts")
                    .striped(true)
                    .num_columns(7)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        for h in [
                            "Account",
                            "Name",
                            "Works for",
                            "State",
                            "May reach",
                            "Start",
                            "",
                        ] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for a in list.iter().filter(|a| is_agent(a)) {
                            ui.label(&a.account).on_hover_text(&a.id);
                            ui.label(match a.person.as_str() {
                                "" => format!("agent:{}", a.name),
                                person => format!("agent:{person}/{}", a.name),
                            });
                            let mut person = a.person.clone();
                            ui.add_enabled_ui(leads, |ui| {
                                person_picker(
                                    ui,
                                    ("agent-person", &a.id),
                                    &mut person,
                                    list,
                                    a.person.is_empty(),
                                );
                            });
                            if person != a.person {
                                call = Some(AccountCall::Allow {
                                    account: a.account.clone(),
                                    name: a.name.clone(),
                                    role: "agent".into(),
                                    person,
                                });
                            }
                            let (text, color) = state(a);
                            ui.label(RichText::new(text).color(color));
                            let shown = s.open.as_ref() == Some(&a.id);
                            let hosts = match a.hosts.len() {
                                0 => "no hosts…".to_string(),
                                1 => a.hosts[0].clone(),
                                n => format!("{n} hosts…"),
                            };
                            let hosts = egui::Button::new(hosts).selected(shown);
                            if ui.add(hosts).clicked() {
                                s.open = (!shown).then(|| a.id.clone());
                                s.host.clear();
                            }
                            ui.horizontal(|ui| copies(ui, a, endpoint.as_ref()));
                            ui.add_enabled_ui(leads, |ui| {
                                let c = &mut s.confirm;
                                if confirm_button(ui, c, &a.id, "Remove", "Shut it out?") {
                                    call = Some(AccountCall::Remove(a.id.clone()));
                                }
                            });
                            ui.end_row();
                        }
                    });
                if let Some(a) = list.iter().find(|a| s.open.as_ref() == Some(&a.id))
                    && let Some(change) = hosts_editor(ui, a, &mut s.host)
                {
                    call = Some(change);
                }
            }
        }
        self.change_accounts(call);
    }
}

fn is_agent(a: &pb::Account) -> bool {
    a.role == "agent"
}

/// Who an agent works for: somebody of the list or, where `project` allows
/// it, nobody in particular. An agent that has a person keeps one, so that
/// what it may do never grows by a slip.
fn person_picker(
    ui: &mut egui::Ui,
    id: impl egui::AsIdSalt,
    person: &mut String,
    list: &[pb::Account],
    project: bool,
) {
    let text = match person.as_str() {
        "" => "the project",
        p => p,
    }
    .to_string();
    egui::ComboBox::from_id_salt(id)
        .selected_text(text)
        .width(crate::panes::z(100.0))
        .show_ui(ui, |ui| {
            if project {
                ui.selectable_value(person, String::new(), "the project")
                    .on_hover_text("A lead decides on what it asks for");
            }
            for a in people(list) {
                ui.selectable_value(person, a.name.clone(), &a.name)
                    .on_hover_text(format!(
                        "It may do what {} may as a {}, and {} decides on what it asks for",
                        a.name, a.role, a.name
                    ));
            }
        });
}

/// What to give somebody: the address they open, or how their agent is
/// started and configured.
pub(super) fn copies(ui: &mut egui::Ui, a: &pb::Account, endpoint: Option<&Endpoint>) {
    let server = endpoint.and_then(Endpoint::remote_project).map(|r| &r.url);
    let local = server.is_none();
    if a.address.is_empty() {
        return;
    }
    if a.role != "agent" {
        if ui
            .button("Copy address")
            .on_hover_text("For `oxytalon --entrance ADDRESS` in that account")
            .clicked()
        {
            ui.ctx().copy_text(a.address.clone());
        }
        if let Some(url) = RemoteUrl::to_entrance(&a.account, &a.address, server)
            && ui
                .button("Copy ssh address")
                .on_hover_text(format!(
                    "What {} opens as a remote project, from another computer:\n{url}",
                    a.name
                ))
                .clicked()
        {
            ui.ctx().copy_text(url);
        }
        return;
    }
    // Where `oxytalon` is on another machine is not known here.
    if !local {
        if ui
            .button("Copy address")
            .on_hover_text("For `oxytalon agent-run ADDRESS` and `agent-connect ADDRESS` there")
            .clicked()
        {
            ui.ctx().copy_text(a.address.clone());
        }
        return;
    }
    let program = start::agent_program();
    let command = start::start_command(Os::here(), &a.account, &program, &a.address);
    if ui
        .button("Copy command")
        .on_hover_text(format!(
            "Starts the agent as that account; put its program in the place of PROGRAM:\n{command}"
        ))
        .clicked()
    {
        ui.ctx().copy_text(command);
    }
    if ui
        .button("Copy MCP configuration")
        .on_hover_text("For the agent's own configuration, in that account")
        .clicked()
    {
        let v = start::mcp_config(&program, &a.address);
        ui.ctx().copy_text(format!("{v:#}"));
    }
}

/// What may be picked as the most to send in a day.
const LIMITS: [(&str, u64); 6] = [
    ("no limit", 0),
    ("1 MiB a day", 1 << 20),
    ("10 MiB a day", 10 << 20),
    ("50 MiB a day", 50 << 20),
    ("200 MiB a day", 200 << 20),
    ("1 GiB a day", 1 << 30),
];

fn limit_text(most: u64) -> String {
    let size = || super::jsminer::size_text(most.try_into().unwrap_or(i64::MAX));
    match LIMITS.iter().find(|l| l.1 == most) {
        Some(l) => l.0.into(),
        None => format!("{} a day", size()),
    }
}

/// The hosts of one account and what was sent there; a change, once asked
/// for.
fn hosts_editor(ui: &mut egui::Ui, a: &pb::Account, host: &mut String) -> Option<AccountCall> {
    let call = |add, remove, limits| AccountCall::Hosts {
        account: a.id.clone(),
        add,
        remove,
        limits,
    };
    let mut change = None;
    ui.group(|ui| {
        ui.label(
            RichText::new(format!(
                "What programs of {} reach when started with the command above: the agent's own \
                 model, a package registry. No targets: those are reached over MCP, in scope. \
                 These connections are not recorded.",
                a.account
            ))
            .weak(),
        );
        for h in &a.hosts {
            ui.horizontal(|ui| {
                if ui.small_button("✕").on_hover_text("Take it off").clicked() {
                    change = Some(call(Vec::new(), vec![h.clone()], Default::default()));
                }
                ui.label(RichText::new(h).code());
                // An older daemon does not count.
                let Some(u) = a.host_use.iter().find(|u| &u.host == h) else {
                    return;
                };
                let sent = super::jsminer::size_text(u.sent_today.try_into().unwrap_or(i64::MAX));
                ui.label(RichText::new(format!("{sent} sent today")).weak())
                    .on_hover_text("Since midnight UTC, or since the server started.");
                let mut most = u.limit_per_day;
                egui::ComboBox::from_id_salt(("host-limit", h))
                    .selected_text(limit_text(most))
                    .show_ui(ui, |ui| {
                        for (text, n) in LIMITS {
                            ui.selectable_value(&mut most, n, text);
                        }
                    });
                if most != u.limit_per_day {
                    let limits = [(h.clone(), most)].into();
                    change = Some(call(Vec::new(), Vec::new(), limits));
                }
            });
        }
        ui.horizontal(|ui| {
            let field = ui.add(
                egui::TextEdit::singleline(host)
                    .hint_text("api.example.com or *.example.com:8443")
                    .desired_width(crate::panes::z(280.0)),
            );
            let enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            let typed = !host.trim().is_empty();
            if (ui.add_enabled(typed, egui::Button::new("Add")).clicked() || enter) && typed {
                let add = vec![host.trim().to_string()];
                change = Some(call(add, Vec::new(), Default::default()));
            }
        });
    });
    change
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_setup_command_names_the_project_and_survives_a_shell() {
        let here = |p: &str| Endpoint::Local(p.into());
        let c = setup_command(&here("/p/acme"), " ");
        assert_eq!(c, "oxytalon --project /p/acme accounts setup oxyagent");
        let odd = setup_command(&here("/p/my acme"), "ai");
        let quoted = if cfg!(windows) {
            "\"/p/my acme\""
        } else {
            "'/p/my acme'"
        };
        assert_eq!(
            odd,
            format!("oxytalon --project {quoted} accounts setup ai")
        );
        let url = oxytalon_api::remote::RemoteUrl::parse("ssh://me@lab/srv/a b").unwrap();
        let there = Endpoint::Remote(oxytalon_api::remote::Remote::new(url));
        assert_eq!(
            setup_command(&there, "a;b"),
            "oxytalon --project '/srv/a b' accounts setup 'a;b'"
        );
    }

    #[test]
    fn a_limit_set_elsewhere_is_shown_as_it_is() {
        assert_eq!(limit_text(0), "no limit");
        assert_eq!(limit_text(10 << 20), "10 MiB a day");
        assert_eq!(limit_text(3 << 20), "3.0 MiB a day");
    }

    #[test]
    fn a_row_says_when_an_account_cannot_come_in() {
        let mut a = pb::Account::default();
        assert_eq!(state(&a).0, "ready");
        a.connections = 2;
        assert_eq!(state(&a).0, "2 connections");
        a.problem = "gone".into();
        assert_eq!(state(&a), ("no entrance: gone".into(), RED));
    }
}
