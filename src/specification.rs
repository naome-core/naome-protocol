//! Offline access to the indexed edition. Names never select filesystem paths.
use crate::{SPECIFICATION, wire::Id};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

macro_rules! modules {
    ($($name:literal),+ $(,)?) => {
        /// Return the exact published bytes, without expanding prerequisites.
        pub fn module(name: &str) -> Option<&'static [u8]> {
            match name {
                $($name => Some(include_bytes!(concat!("../spec/modules/", $name, ".json"))),)+
                _ => None,
            }
        }
    };
}
modules!(
    "encoding",
    "exchange",
    "evidence",
    "science",
    "corrections",
    "assessment",
    "conformance"
);

/// Retrieve the exact profile, kit or example via its index-relative path.
pub fn resource(path: &str) -> Option<&'static [u8]> {
    match path {
        "kits/A.json" => Some(include_bytes!("../spec/kits/A.json")),
        "kits/research-profile.txt" => Some(include_bytes!("../spec/kits/research-profile.txt")),
        "examples/exchange.json" => Some(include_bytes!("../spec/examples/exchange.json")),
        _ => None,
    }
}

fn verify(data: &[u8], pin: &Value) -> Result<()> {
    ensure!(
        pin["id"] == Id::blob(data).to_string()
            && pin["sha256"] == hex::encode(Sha256::digest(data)),
        "specification identity mismatch"
    );
    Ok(())
}

fn merge(target: &mut Value, part: Value) -> Result<()> {
    let (Value::Object(target), Value::Object(part)) = (target, part) else {
        anyhow::bail!("conflicting specification definitions")
    };
    for (key, value) in part {
        if let Some(old) = target.get_mut(&key) {
            merge(old, value)?;
        } else {
            target.insert(key, value);
        }
    }
    Ok(())
}

fn names(list: &Value) -> Result<impl Iterator<Item = Result<&str>>> {
    Ok(list
        .as_array()
        .context("missing specification list")?
        .iter()
        .map(|v| v.as_str().context("invalid specification reference")))
}

fn load<'a>(
    index: &'a Value,
    name: &'a str,
    active: &mut BTreeSet<&'a str>,
    done: &mut BTreeSet<&'a str>,
    result: &mut Value,
) -> Result<()> {
    if done.contains(name) {
        return Ok(());
    }
    ensure!(active.insert(name), "cyclic specification dependency");
    let pin = index["modules"]
        .get(name)
        .context("unknown specification module")?;
    for dependency in names(&pin["requires"])? {
        load(index, dependency?, active, done, result)?;
    }
    for path in names(&pin["resources"])? {
        let path = path?;
        verify(
            resource(path).context("missing specification resource")?,
            &index["resources"][path],
        )?;
    }
    let bytes = module(name).context("missing specification module")?;
    ensure!(
        pin["path"] == format!("modules/{name}.json"),
        "incorrect module path"
    );
    verify(bytes, pin)?;
    merge(result, serde_json::from_slice(bytes)?)?;
    active.remove(name);
    done.insert(name);
    Ok(())
}

/// Resolve one module with its prerequisites, or the complete edition for `None`.
/// Only the selected fragments and resources are decoded or hashed.
pub fn resolve(selected: Option<&str>) -> Result<Value> {
    let index: Value = serde_json::from_slice(SPECIFICATION)?;
    let mut result = index.clone();
    let mut active = BTreeSet::new();
    let mut done = BTreeSet::new();
    if let Some(name) = selected {
        load(&index, name, &mut active, &mut done, &mut result)?;
    } else {
        for name in index["modules"]
            .as_object()
            .context("missing specification index")?
            .keys()
        {
            load(&index, name, &mut active, &mut done, &mut result)?;
        }
    }
    Ok(result)
}
