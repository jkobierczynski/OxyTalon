//! The people of a team in the Project view: who may open this project from
//! an account of their own, what each may do there, and the address they open.
//! The daemon decides every change; what is greyed out here only says so first.

use eframe::egui::{self, RichText};
use oxytalon_api::pb;

use super::accounts::{copies, state};
use super::secrets::confirm_button;
use super::{App, RED};
use crate::client::{AccountCall, Endpoint};

/// The roles a person can be given, with what each may do.
pub(super) const ROLES: [(&str, &str); 3] = [
    ("viewer", "Reads everything, changes and sends nothing"),
    (
        "tester",
        "Also sends requests, scans, edits findings and notes, and decides on what their own \
         agents ask for",
    ),
    (
        "lead",
        "Also decides about scope, people, the network, the CA, stored secrets and extensions, \
         and on what every agent asks for",
    ),
];

/// The form for somebody new.
pub struct TeamForm {
    account: String,
    name: String,
    role: String,
}

impl Default for TeamForm {
    fn default() -> Self {
        Self {
            account: String::new(),
            name: String::new(),
            role: "tester".into(),
        }
    }
}

/// Who the app is in the project it has open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Me {
    pub name: String,
    /// `owner`, a role, or empty while it is not known.
    pub role: String,
}

impl Me {
    /// `caller` is what the daemon calls this connection. Only a person who
    /// comes in at an entrance is somebody of the list.
    pub fn new(at_entrance: bool, caller: Option<&str>, list: &[pb::Account]) -> Self {
        let name = caller.unwrap_or_default();
        let name = name.strip_prefix("user:").unwrap_or(name).to_string();
        let role = if at_entrance {
            people(list)
                .find(|a| a.name == name)
                .map(|a| a.role.clone())
                .unwrap_or_default()
        } else {
            "owner".into()
        };
        Self { name, role }
    }

    /// Whether they may change who uses the project.
    pub fn leads(&self) -> bool {
        matches!(self.role.as_str(), "owner" | "lead")
    }
}

/// The people of the list, without the agents.
pub(super) fn people(list: &[pb::Account]) -> impl Iterator<Item = &pb::Account> {
    list.iter().filter(|a| a.role != "agent")
}

pub(super) const ONLY_LEADS: &str = "Only a lead changes who may use this project";

/// A choice of role; true when another was picked.
fn role_picker(ui: &mut egui::Ui, id: impl egui::AsIdSalt, role: &mut String) -> bool {
    let before = role.clone();
    egui::ComboBox::from_id_salt(id)
        .selected_text(role.as_str())
        .width(crate::panes::z(80.0))
        .show_ui(ui, |ui| {
            for (r, does) in ROLES {
                ui.selectable_value(role, r.to_string(), r)
                    .on_hover_text(does);
            }
        });
    *role != before
}

impl App {
    /// Who the app is here, from the daemon's status and the list.
    pub(super) fn me(&self) -> Me {
        Me::new(
            self.project
                .as_ref()
                .is_some_and(|e| e.entrance().is_some()),
            self.status.as_ref().map(|s| s.caller.as_str()),
            self.accounts.list.as_deref().unwrap_or_default(),
        )
    }

    pub(super) fn team_section(&mut self, ui: &mut egui::Ui) {
        self.poll_accounts();
        let me = self.me();
        let endpoint = self.project.clone();
        let s = &mut self.accounts;
        ui.heading("Team");
        ui.label(
            RichText::new(
                "Several people can work in this project at the same time. Each signs in with an \
                 account of their own on the daemon's machine, usually over SSH, so the system \
                 says who they are and no password is shared.",
            )
            .weak(),
        );
        ui.horizontal(|ui| {
            match me.role.as_str() {
                "owner" => ui.label("The project belongs to your account: you may do everything."),
                "" => ui.label(""),
                role => {
                    let does = ROLES.iter().find(|r| r.0 == role).map_or("", |r| r.1);
                    ui.label(format!("You are {}, a {role}.", me.name))
                        .on_hover_text(does)
                }
            };
        });
        let mut call = None;
        ui.add_enabled_ui(me.leads(), |ui| {
            ui.horizontal(|ui| {
                ui.label("Account");
                ui.add(
                    egui::TextEdit::singleline(&mut s.team.account)
                        .hint_text("anna")
                        .desired_width(crate::panes::z(120.0)),
                )
                .on_hover_text("The name of an account that exists on the daemon's machine");
                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut s.team.name)
                        .hint_text("the same")
                        .desired_width(crate::panes::z(120.0)),
                )
                .on_hover_text("Their name in flows, findings and the audit log");
                ui.label("Role");
                role_picker(ui, "team-new-role", &mut s.team.role);
                let typed = !s.team.account.trim().is_empty();
                if ui
                    .add_enabled(typed, egui::Button::new("Add person"))
                    .clicked()
                {
                    call = Some(AccountCall::Allow {
                        account: s.team.account.trim().into(),
                        name: s.team.name.trim().into(),
                        role: s.team.role.clone(),
                        person: String::new(),
                    });
                }
            });
        })
        .response
        .on_disabled_hover_text(ONLY_LEADS);
        match &s.note {
            Some(Ok(t)) => {
                ui.label(t);
            }
            Some(Err(e)) => {
                ui.label(RichText::new(e).color(RED));
            }
            None => {}
        }
        match s.list.as_deref() {
            None => {
                ui.label(RichText::new("Listing…").weak());
            }
            Some(list) if people(list).next().is_none() => {
                ui.label(RichText::new("Nobody else works in this project yet.").weak());
            }
            Some(list) => {
                egui::Grid::new("team-people")
                    .striped(true)
                    .num_columns(6)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        for h in ["Name", "Account", "Role", "State", "Opens", ""] {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for a in people(list) {
                            let row = person_row(ui, a, &me, endpoint.as_ref(), &mut s.confirm);
                            call = row.or(call.take());
                            ui.end_row();
                        }
                    });
            }
        }
        self.change_accounts(call);
    }
}

fn person_row(
    ui: &mut egui::Ui,
    a: &pb::Account,
    me: &Me,
    endpoint: Option<&Endpoint>,
    confirm: &mut Option<String>,
) -> Option<AccountCall> {
    let mut call = None;
    let mine = me.role != "owner" && a.name == me.name;
    ui.label(if mine {
        RichText::new(format!("{} (you)", a.name)).strong()
    } else {
        RichText::new(&a.name)
    });
    ui.label(&a.account).on_hover_text(&a.id);
    let mut role = a.role.clone();
    let changed = ui
        .add_enabled_ui(me.leads(), |ui| {
            role_picker(ui, ("team-role", &a.id), &mut role)
        })
        .inner;
    if changed {
        call = Some(AccountCall::Allow {
            account: a.account.clone(),
            name: a.name.clone(),
            role,
            person: String::new(),
        });
    }
    let (text, color) = state(a);
    ui.label(RichText::new(text).color(color));
    ui.horizontal(|ui| copies(ui, a, endpoint));
    ui.add_enabled_ui(me.leads(), |ui| {
        if confirm_button(ui, confirm, &a.id, "Remove", "Shut them out?") {
            call = Some(AccountCall::Remove(a.id.clone()));
        }
    })
    .response
    .on_disabled_hover_text(ONLY_LEADS);
    call
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, role: &str) -> pb::Account {
        pb::Account {
            name: name.into(),
            role: role.into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_app_knows_who_it_is_and_never_guesses_a_role() {
        let list = [
            row("anna", "lead"),
            row("tom", "tester"),
            row("bot", "agent"),
        ];
        let me = |entrance, caller| Me::new(entrance, caller, &list);
        assert!(me(true, Some("user:anna")).leads());
        let tom = me(true, Some("user:tom"));
        assert_eq!((tom.name.as_str(), tom.role.as_str()), ("tom", "tester"));
        assert!(!tom.leads());
        // Not known yet, not on the list, or an agent's name.
        for caller in [None, Some("user:eve"), Some("user:bot")] {
            let me = me(true, caller);
            assert_eq!(me.role, "");
            assert!(!me.leads());
        }
        // The project's own account may have the name of somebody listed.
        assert_eq!(me(false, Some("user:tom")).role, "owner");
    }

    #[test]
    fn agents_are_not_listed_as_people() {
        let list = [row("anna", "viewer"), row("bot", "agent")];
        let names: Vec<_> = people(&list).map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["anna"]);
    }
}
