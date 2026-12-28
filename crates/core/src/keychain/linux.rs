//! The Secret Service of the desktop session, over D-Bus
//! (<https://specifications.freedesktop.org/secret-service/latest/>).
//!
//! The text crosses the account's own session bus as it is ("plain"): who
//! can listen there can also ask the keyring itself.

use std::collections::HashMap;

use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{DynamicType, ObjectPath, OwnedObjectPath, OwnedValue, Type, Value};

use super::{Keychain, Refused};

const SERVICE: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const I_SERVICE: &str = "org.freedesktop.Secret.Service";
const I_COLLECTION: &str = "org.freedesktop.Secret.Collection";
const I_ITEM: &str = "org.freedesktop.Secret.Item";
const I_PROMPT: &str = "org.freedesktop.Secret.Prompt";

pub struct SecretService {
    entry: String,
}

/// A secret as it crosses the bus: session, parameters, value, content type.
#[derive(serde::Serialize, serde::Deserialize, Type)]
struct Secret {
    session: OwnedObjectPath,
    parameters: Vec<u8>,
    value: Vec<u8>,
    content_type: String,
}

impl SecretService {
    pub fn new(entry: &str) -> Self {
        Self {
            entry: entry.into(),
        }
    }

    fn attributes(&self) -> HashMap<&str, &str> {
        HashMap::from([("application", "oxytalon"), ("entry", &*self.entry)])
    }
}

fn refused(e: zbus::Error) -> Refused {
    let zbus::Error::MethodError(name, text, _) = &e else {
        return Refused::Failed(e.to_string());
    };
    let why = text.clone().unwrap_or_else(|| name.to_string());
    match name.as_str() {
        "org.freedesktop.Secret.Error.IsLocked" => Refused::Locked(why),
        // Nobody serves it, or its program does not start here.
        n if n == "org.freedesktop.DBus.Error.ServiceUnknown"
            || n == "org.freedesktop.DBus.Error.NameHasNoOwner"
            || n.starts_with("org.freedesktop.DBus.Error.Spawn.") =>
        {
            Refused::Absent("no program keeps secrets for this session".into())
        }
        _ => Refused::Failed(why),
    }
}

fn locked() -> Refused {
    Refused::Locked("it is locked".into())
}

/// Where the service says "none".
fn is_none(p: &ObjectPath<'_>) -> bool {
    p.as_str() == "/"
}

struct Bus(Connection);

impl Bus {
    fn open() -> Result<Self, Refused> {
        Connection::session()
            .map(Self)
            .map_err(|e| Refused::Absent(format!("this session has no D-Bus ({e})")))
    }

    fn call<B, R>(&self, path: &str, interface: &str, method: &str, body: &B) -> Result<R, Refused>
    where
        B: serde::Serialize + DynamicType,
        R: serde::de::DeserializeOwned + Type,
    {
        self.0
            .call_method(Some(SERVICE), path, Some(interface), method, body)
            .and_then(|m| m.body().deserialize::<R>())
            .map_err(refused)
    }

    /// A session of the service, which every secret names.
    fn session(&self) -> Result<OwnedObjectPath, Refused> {
        let (_, session): (OwnedValue, OwnedObjectPath) =
            self.call(ROOT, I_SERVICE, "OpenSession", &("plain", Value::from("")))?;
        Ok(session)
    }

    /// The collection new entries go to.
    fn collection(&self) -> Result<OwnedObjectPath, Refused> {
        let c: OwnedObjectPath = self.call(ROOT, I_SERVICE, "ReadAlias", &("default",))?;
        if is_none(&c) {
            return Err(Refused::Absent("this account has no keyring yet".into()));
        }
        Ok(c)
    }

    fn is_locked(&self, collection: &ObjectPath<'_>) -> Result<bool, Refused> {
        let v: OwnedValue = self.call(
            collection.as_str(),
            "org.freedesktop.DBus.Properties",
            "Get",
            &(I_COLLECTION, "Locked"),
        )?;
        bool::try_from(v).map_err(|e| Refused::Failed(e.to_string()))
    }

    /// Open what is locked, asking the person when the service wants to.
    fn unlock(&self, path: &OwnedObjectPath, ask: bool) -> Result<(), Refused> {
        if !ask {
            return Err(locked());
        }
        let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) =
            self.call(ROOT, I_SERVICE, "Unlock", &(vec![path],))?;
        self.prompt(&prompt, ask)
    }

    /// Show the service's question and wait for the answer.
    fn prompt(&self, prompt: &OwnedObjectPath, ask: bool) -> Result<(), Refused> {
        if is_none(prompt) {
            return Ok(());
        }
        if !ask {
            return Err(locked());
        }
        let p = Proxy::new(&self.0, SERVICE, prompt.as_str(), I_PROMPT).map_err(refused)?;
        // Listening before it is shown, or a quick answer is missed.
        let mut done = p.receive_signal("Completed").map_err(refused)?;
        p.call_method("Prompt", &("",)).map_err(refused)?;
        let answer = done
            .next()
            .ok_or_else(|| Refused::Failed("it went away".into()))?;
        let (dismissed, _): (bool, OwnedValue) = answer.body().deserialize().map_err(refused)?;
        if dismissed {
            return Err(Refused::Locked("you closed its question".into()));
        }
        Ok(())
    }

    /// The entry, readable. A keyring that is locked may not say that it has
    /// one, so `None` is only for one that is open.
    fn find(&self, s: &SecretService, ask: bool) -> Result<Option<OwnedObjectPath>, Refused> {
        let search = || -> Result<(Vec<OwnedObjectPath>, Vec<OwnedObjectPath>), Refused> {
            self.call(ROOT, I_SERVICE, "SearchItems", &(s.attributes(),))
        };
        let (open, shut) = search()?;
        if let Some(item) = open.into_iter().next() {
            return Ok(Some(item));
        }
        if let Some(item) = shut.into_iter().next() {
            self.unlock(&item, ask)?;
            return Ok(Some(item));
        }
        let collection = self.collection()?;
        if !self.is_locked(&collection)? {
            return Ok(None);
        }
        self.unlock(&collection, ask)?;
        Ok(search()?.0.into_iter().next())
    }
}

impl Keychain for SecretService {
    fn place(&self) -> String {
        format!("the keyring of the desktop session, \"{}\"", self.entry)
    }

    fn read(&self, ask: bool) -> Result<Option<String>, Refused> {
        let bus = Bus::open()?;
        let Some(item) = bus.find(self, ask)? else {
            return Ok(None);
        };
        let secret: (Secret,) = bus.call(item.as_str(), I_ITEM, "GetSecret", &(bus.session()?,))?;
        String::from_utf8(secret.0.value)
            .map(Some)
            .map_err(|_| Refused::Failed("it holds no text".into()))
    }

    fn write(&self, text: &str, ask: bool) -> Result<(), Refused> {
        let bus = Bus::open()?;
        let collection = bus.collection()?;
        if bus.is_locked(&collection)? {
            bus.unlock(&collection, ask)?;
        }
        let properties = HashMap::from([
            (
                "org.freedesktop.Secret.Item.Label",
                Value::from(self.entry.as_str()),
            ),
            (
                "org.freedesktop.Secret.Item.Attributes",
                Value::from(self.attributes()),
            ),
        ]);
        let secret = Secret {
            session: bus.session()?,
            parameters: Vec::new(),
            value: text.as_bytes().to_vec(),
            content_type: "text/plain; charset=utf8".into(),
        };
        let (_, prompt): (OwnedObjectPath, OwnedObjectPath) = bus.call(
            collection.as_str(),
            I_COLLECTION,
            "CreateItem",
            &(properties, secret, true),
        )?;
        bus.prompt(&prompt, ask)
    }

    fn delete(&self) -> Result<(), Refused> {
        let bus = Bus::open()?;
        let Some(item) = bus.find(self, false)? else {
            return Ok(());
        };
        let prompt: OwnedObjectPath = bus.call(item.as_str(), I_ITEM, "Delete", &())?;
        bus.prompt(&prompt, false)
    }
}
