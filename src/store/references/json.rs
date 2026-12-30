//! Apply the published, generated ID slots to a presentation copy only.
//! Canonical serialization, evaluation, signatures and wire bytes never enter here.
use super::*;
use crate::{evaluation::ReceiptBranch, profile::unique_json};
use ArchiveError::InvalidReference;
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::sync::LazyLock;

static SLOTS: LazyLock<Value> = LazyLock::new(|| {
    // Skip the command schemas and prose on local reads.
    #[derive(serde::Deserialize)]
    struct Module {
        generated: Generated,
    }
    #[derive(serde::Deserialize)]
    struct Generated {
        navigation: Value,
    }
    let bytes = crate::specification::module("cli").unwrap();
    serde_json::from_slice::<Module>(bytes)
        .unwrap()
        .generated
        .navigation
});

impl References<'_> {
    /// Render a typed local result using its published declaration name.
    /// Full identifiers are retained when a short name cannot be verified.
    pub fn compact(self, declaration: &str, data: &impl Serialize) -> Result<Value> {
        self.translate(declaration, serde_json::to_value(data)?, true)
    }

    /// Restore the full IDs in a local presentation. This does not grant access
    /// or verify the result. Deserialize and check the canonical value normally.
    pub fn expand(self, declaration: &str, data: Value) -> Result<Value> {
        self.translate(declaration, data, false)
    }

    fn translate(self, declaration: &str, mut data: Value, compact: bool) -> Result<Value> {
        self.batch(|batch| batch.walk(&Value::from(declaration), &mut data, compact))?;
        Ok(data)
    }

    /// Accept local request syntax, preserving duplicate-key rejection and
    /// exact scientific numbers. Stored requests always use ordinary serde.
    pub fn decode<T: DeserializeOwned>(self, declaration: &str, bytes: &[u8]) -> Result<T> {
        let error = match serde_json::from_slice(bytes) {
            Ok(data) => return Ok(data),
            Err(error) => error,
        };
        let mut data = unique_json::from_slice(bytes)?;
        let changed =
            self.batch(|batch| batch.walk(&Value::from(declaration), &mut data, false))?;
        ensure!(changed, error);
        Ok(serde_json::from_slice(&serde_json::to_vec(&data)?)?)
    }
}

impl Batch<'_> {
    fn lookup(&mut self, role: &'static str, text: &str) -> Result<Id> {
        let key = (role, text.to_owned());
        if let Some(id) = self.names.get(&key) {
            return Ok(*id);
        }
        ensure!(
            self.remaining > 0 && self.names.len() < MAX_PREFIX_CANDIDATES,
            ArchiveError::ReferenceLimit
        );
        let db = self.scope.archive;
        let id = match role {
            "head" => db.resolve_head_ref(&text.parse().map_err(|_| InvalidReference)?)?,
            "custody" => db.resolve_custody_ref(&text.parse().map_err(|_| InvalidReference)?)?,
            _ => self.object(
                &text.parse().map_err(|_| InvalidReference)?,
                role == "local",
            )?,
        };
        self.names.insert(key, id);
        Ok(id)
    }

    fn name(&mut self, role: &'static str, text: &mut String, compact: bool) -> Result<bool> {
        if compact {
            let id: Id = text.parse()?;
            let digits = &text[4..4 + NAVIGATION_DIGITS];
            let short = if !id.is_record() && matches!(role, "member" | "local") {
                format!("b:{digits}")
            } else {
                digits.to_owned()
            };
            // Missing, withheld and ambiguous targets all retain the literal
            // already present in the report. Never print another candidate.
            if !self.lookup(role, &short).is_ok_and(|found| found == id) {
                return Ok(false);
            }
            *text = short;
        } else if text.parse::<Id>().is_err() {
            *text = self.lookup(role, text)?.to_string();
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn walk(&mut self, plan: &Value, data: &mut Value, compact: bool) -> Result<bool> {
        let mut changed = false;
        match (plan, data) {
            (_, Value::Null) => {}
            (Value::String(name), data) => {
                let role = match name.as_str() {
                    "head" => "head",
                    "local" => "local",
                    "member" => "member",
                    "custody" => "custody",
                    "Document"
                        if matches!(data["kind"].as_str(), Some("attestation" | "policy")) =>
                    {
                        return Ok(false);
                    }
                    "ReceiptBranch"
                        if !ReceiptBranch::RESERVED_FIELDS
                            .iter()
                            .any(|key| data.get(*key).is_some()) =>
                    {
                        return Ok(false);
                    }
                    _ => return self.walk(SLOTS.get(name).ok_or(InvalidReference)?, data, compact),
                };
                if let Value::String(text) = data {
                    return self.name(role, text, compact);
                }
            }
            (Value::Array(items), Value::Array(values)) => {
                for value in values {
                    changed |= self.walk(&items[0], value, compact)?;
                }
            }
            (Value::Object(slots), Value::Object(fields)) => {
                if let Some(plan) = slots.get("$keys") {
                    for (key, value) in std::mem::take(fields) {
                        let mut key = Value::String(key);
                        changed |= self.walk(plan, &mut key, compact)?;
                        let Value::String(key) = key else {
                            unreachable!()
                        };
                        ensure!(fields.insert(key, value).is_none(), InvalidReference);
                    }
                }
                for (field, value) in fields {
                    if let Some(slot) = slots.get("$values").or_else(|| slots.get(field)) {
                        changed |= self.walk(slot, value, compact)?;
                    }
                }
            }
            _ => {}
        }
        Ok(changed)
    }
}
