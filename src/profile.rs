mod measurement;
mod public_key;
pub use public_key::PublicKey;
pub(crate) mod unique_json;

use crate::wire::{Edge, Id, Record, Term};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &[u8] = include_bytes!("../spec/kits/research-profile.txt");
pub const MEASUREMENT_PROFILE: &[u8] = include_bytes!("../spec/kits/measurement-profile.txt");

/// Published comparison rules for scoped source corrections.
pub const TABLE_ROWS: &[u8] = include_bytes!("../spec/kits/table-rows.txt");
pub const INSTRUMENT_TIME: &[u8] = include_bytes!("../spec/kits/instrument-time.txt");

pub(crate) fn supported_profile(id: Id) -> Option<&'static [u8]> {
    static PROFILES: std::sync::LazyLock<[(Id, &[u8]); 2]> = std::sync::LazyLock::new(|| {
        [
            (Id::blob(PROFILE), PROFILE),
            (Id::blob(MEASUREMENT_PROFILE), MEASUREMENT_PROFILE),
        ]
    });
    PROFILES
        .iter()
        .find_map(|&(profile, bytes)| (profile == id).then_some(bytes))
}

pub const PUBLIC: &[u8] = br#"{"purposes":["read","train"],"version":1}"#;
pub const READ_ONLY: &[u8] = br#"{"purposes":["read"],"version":1}"#;

pub(crate) const RESEARCH_POLICY: &str = "research-policy";
pub(crate) const CALIBRATION_EVENT_IDENTITY: &str = "calibration-event-identity";

#[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
#[repr(u64)]
pub enum Kind {
    Profile = 1,
    Question,
    Plan,
    Occurrence,
    Derivation,
    Claim,
    Argument,
    Assessment,
    Notice,
    Decision,
    Attestation,
    Mapping,
    Label,
    Manifest,
    Model,
    Calibration,
    Guarantee,
    Projection,
    Policy,
    Authority,
    Closure,
    Selection,
    Descriptor,
}
impl Kind {
    pub fn decode(n: u64) -> Result<Self> {
        const ALL: [Kind; 23] = [
            Kind::Profile,
            Kind::Question,
            Kind::Plan,
            Kind::Occurrence,
            Kind::Derivation,
            Kind::Claim,
            Kind::Argument,
            Kind::Assessment,
            Kind::Notice,
            Kind::Decision,
            Kind::Attestation,
            Kind::Mapping,
            Kind::Label,
            Kind::Manifest,
            Kind::Model,
            Kind::Calibration,
            Kind::Guarantee,
            Kind::Projection,
            Kind::Policy,
            Kind::Authority,
            Kind::Closure,
            Kind::Selection,
            Kind::Descriptor,
        ];
        ALL.iter()
            .copied()
            .find(|k| *k as u64 == n)
            .context("unknown kind")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Document {
    /// An explicit envelope profile. An absent pin lets the writer select the default layout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Id>,
    pub kind: Kind,
    pub subject: String,
    pub scope: String,
    #[serde(deserialize_with = "unique_json::fields")]
    pub fields: BTreeMap<String, Value>,
    #[serde(default)]
    pub inputs: Vec<Link>,
}
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub role: String,
    pub target: Id,
    #[serde(default)]
    pub qualifier: String,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DependencyRole {
    Outcome,
    Evidence,
    Audit,
    ReceiptContext,
}

impl Document {
    pub fn new(
        kind: Kind,
        subject: &str,
        scope: &str,
        fields: Value,
        inputs: Vec<Link>,
    ) -> Result<Self> {
        let Value::Object(mut fields) = fields else {
            bail!("research fields must be an object")
        };
        fields.values_mut().try_for_each(unique_json::normalize)?;
        Ok(Self {
            profile: None,
            kind,
            subject: subject.into(),
            scope: scope.into(),
            fields: fields.into_iter().collect(),
            inputs,
        })
    }
    pub fn encode(&self, access: Id) -> Result<Record> {
        if let Some(profile) = self.profile {
            return self.encode_with_profile(access, profile);
        }
        if let Some(fields) = self.measurement_fields() {
            return self.envelope(MEASUREMENT_PROFILE, fields.encode(self), access);
        }
        self.encode_research(access)
    }

    /// Encode in the declared profile even if another profile accepts the same fields.
    fn encode_with_profile(&self, access: Id, profile: Id) -> Result<Record> {
        match supported_profile(profile) {
            Some(PROFILE) => self.encode_research(access),
            Some(MEASUREMENT_PROFILE) => {
                let fields = self
                    .measurement_fields()
                    .context("invalid paired measurement")?;
                self.envelope(MEASUREMENT_PROFILE, fields.encode(self), access)
            }
            _ => bail!("unknown profile"),
        }
    }

    fn encode_research(&self, access: Id) -> Result<Record> {
        let body = unique_json::canonical_bytes(serde_json::to_value((
            &self.subject,
            &self.scope,
            &self.fields,
        ))?)?;
        self.envelope(PROFILE, Term::Bytes(body), access)
    }
    fn measurement_fields(&self) -> Option<measurement::Fields> {
        if self.kind != Kind::Occurrence {
            return None;
        }
        serde_json::from_value(serde_json::to_value(&self.fields).ok()?).ok()
    }
    fn envelope(&self, profile: &[u8], body: Term, access: Id) -> Result<Record> {
        ensure!(
            !self.subject.is_empty() && !self.scope.is_empty(),
            "empty subject or scope"
        );
        let mut seen = BTreeSet::new();
        for l in &self.inputs {
            ensure!(
                !l.role.is_empty() && seen.insert((&l.role, l.target, &l.qualifier)),
                "duplicate or empty role"
            );
        }
        Ok(Record {
            kind: self.kind as u64,
            profile: Id::blob(profile),
            access,
            body,
            critical: vec![],
            edges: self
                .inputs
                .iter()
                .map(|l| Edge {
                    role: 1,
                    target: l.target,
                    qualifier: Term::Array(vec![
                        Term::Text(l.role.clone()),
                        Term::Text(l.qualifier.clone()),
                    ]),
                })
                .collect(),
        })
    }
    pub fn decode(r: &Record) -> Result<Self> {
        ensure!(r.critical.is_empty(), "unknown critical extension");
        let kind = Kind::decode(r.kind)?;
        let profile = supported_profile(r.profile).context("unknown profile")?;
        let (subject, scope, fields) = if profile == PROFILE {
            let Term::Bytes(bytes) = &r.body else {
                bail!("invalid research body")
            };
            let (subject, scope, fields) = serde_json::from_slice(bytes)?;
            (subject, scope, unique_json::parse_fields(fields)?)
        } else {
            ensure!(kind == Kind::Occurrence, "invalid measurement kind");
            measurement::Fields::decode(&r.body)?
        };
        let mut inputs = Vec::new();
        for e in &r.edges {
            ensure!(e.role == 1, "unknown input role");
            let Term::Array(a) = &e.qualifier else {
                bail!("invalid qualifier")
            };
            let [Term::Text(role), Term::Text(qualifier)] = a.as_slice() else {
                bail!("invalid role and qualifier")
            };
            inputs.push(Link {
                role: role.clone(),
                target: e.target,
                qualifier: qualifier.clone(),
            });
        }
        let mut d = Self {
            profile: None,
            kind,
            subject,
            scope,
            fields,
            inputs,
        };
        let encoded = d.encode_with_profile(r.access, r.profile)?;
        ensure!(encoded == *r, "noncanonical research record");
        // Preserve the pin in a typed export when automatic re-import would choose another layout.
        if profile == PROFILE && d.measurement_fields().is_some() {
            d.profile = Some(r.profile);
        }
        Ok(d)
    }
    pub(crate) fn dependency_role(&self, link: &Link) -> DependencyRole {
        match link.role.as_str() {
            "reading" | "outcome" | "outcome-input" => DependencyRole::Outcome,
            "correction" | "previous-result" | "previous-version" => DependencyRole::Audit,
            "dependency" | "visible-notice" | "required-notice" | "previous-receipt"
            | "reassessed-from"
                if self.kind == Kind::Assessment
                    && self.fields.contains_key("original_transcript") =>
            {
                DependencyRole::ReceiptContext
            }
            _ => DependencyRole::Evidence,
        }
    }

    /// Follow scientific outcome inputs and the complete payload of a captured observation.
    pub(crate) fn outcome_inputs(&self) -> impl Iterator<Item = Id> + '_ {
        self.inputs
            .iter()
            .filter(move |link| {
                self.dependency_role(link) == DependencyRole::Outcome
                    || (self.kind == Kind::Occurrence
                        && self.scope == crate::payload::CAPTURED_EVIDENCE_SCOPE
                        && link.role == "payload")
            })
            .map(|link| link.target)
    }

    pub fn roles<'a>(&'a self, role: &'a str) -> impl Iterator<Item = Id> + 'a {
        self.inputs
            .iter()
            .filter(move |l| l.role == role)
            .map(|l| l.target)
    }
    pub fn one(&self, role: &str) -> Result<Id> {
        let mut r = self.roles(role);
        let id = r.next().with_context(|| format!("missing {role}"))?;
        ensure!(r.next().is_none(), "ambiguous {role}");
        Ok(id)
    }
    pub(crate) fn argument_method(&self) -> Option<&str> {
        if self.kind != Kind::Argument {
            return None;
        }
        self.fields.get("method")?.as_str()
    }

    pub(crate) fn require_argument_method(&self) -> Result<&str> {
        // These diagnostics are also frozen in unresolved assessment transcripts.
        self.argument_method().with_context(|| {
            if self.fields.contains_key("method") {
                "invalid method"
            } else {
                "missing method"
            }
        })
    }

    pub fn field<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<T> {
        serde_json::from_value(
            self.fields
                .get(key)
                .with_context(|| format!("missing {key}"))?
                .clone(),
        )
        .with_context(|| format!("invalid {key}"))
    }
}
pub fn link(role: &str, target: Id) -> Link {
    Link {
        role: role.into(),
        target,
        qualifier: String::new(),
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Access {
    version: u8,
    purposes: Vec<String>,
    #[serde(
        default,
        deserialize_with = "decode_training_grant",
        skip_serializing_if = "Option::is_none"
    )]
    training: Option<TrainingGrant>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrainingGrant {
    project: String,
    not_before: u64,
    expires: u64,
}

impl Access {
    pub(crate) fn derived() -> Self {
        Self {
            version: 1,
            purposes: vec!["read".into(), "train".into()],
            training: None,
        }
    }

    pub(crate) fn restrict_to(&mut self, bytes: &[u8]) -> Result<()> {
        let source: Self = serde_json::from_slice(bytes)?;
        ensure!(source.version == 1, "unknown source access policy");
        ensure!(
            source.purposes.iter().any(|p| p == "read"),
            "source is unavailable for reading"
        );
        self.purposes.retain(|p| source.purposes.contains(p));
        if let Some(grant) = source.training {
            let active = self.training.get_or_insert_with(|| TrainingGrant {
                project: grant.project.clone(),
                not_before: grant.not_before,
                expires: grant.expires,
            });
            active.not_before = active.not_before.max(grant.not_before);
            active.expires = active.expires.min(grant.expires);
            if active.project != grant.project
                || active.project.is_empty()
                || active.not_before >= active.expires
            {
                self.purposes.retain(|p| p != "train");
            }
        }
        if !self.purposes.iter().any(|p| p == "train") {
            self.training = None;
        }
        Ok(())
    }

    pub(crate) fn check_projection(requested: &[u8], sources: &[u8]) -> Result<()> {
        let grant: Self = serde_json::from_slice(requested)?;
        ensure!(
            grant
                .purposes
                .iter()
                .all(|p| matches!(p.as_str(), "read" | "train")),
            "unsupported projection purpose"
        );
        if let Some(rule) = &grant.training {
            ensure!(
                !rule.project.trim().is_empty()
                    && rule.not_before < rule.expires
                    && grant.purposes.iter().any(|p| p == "train"),
                "invalid projection training grant"
            );
        }
        let mut effective = Self::derived();
        effective.restrict_to(requested)?;
        let requested_rights = effective.bytes()?;
        effective.restrict_to(sources)?;
        ensure!(
            effective.bytes()? == requested_rights,
            "projection grant exceeds source permissions"
        );
        Ok(())
    }

    pub(crate) fn bytes(&self) -> Result<Vec<u8>> {
        // Match the sorted keys of the bootstrap grants and the research JSON grammar.
        Ok(unique_json::canonical_bytes(serde_json::to_value(self)?)?)
    }
}

fn decode_training_grant<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<TrainingGrant>, D::Error> {
    TrainingGrant::deserialize(decoder).map(Some)
}

pub(crate) struct TrainingAccess<'a> {
    project: Option<&'a str>,
    pub(crate) checked_at: u64,
}

impl<'a> TrainingAccess<'a> {
    pub(crate) fn new(project: Option<&'a str>) -> Result<Self> {
        ensure!(
            project.is_none_or(|name| !name.trim().is_empty()),
            "empty training project"
        );
        let checked_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        Ok(Self {
            project,
            checked_at,
        })
    }
    pub(crate) fn allows(&self, bytes: &[u8]) -> bool {
        permits_purpose(
            bytes,
            "train",
            self.project.map(|project| (project, self.checked_at)),
        )
    }
}

pub fn allows(bytes: &[u8], purpose: &str) -> bool {
    permits_purpose(bytes, purpose, None)
}

fn permits_purpose(bytes: &[u8], purpose: &str, context: Option<(&str, u64)>) -> bool {
    let Ok(access) = serde_json::from_slice::<Access>(bytes) else {
        return false;
    };
    if access.version != 1 || !access.purposes.iter().any(|p| p == purpose) {
        return false;
    }
    if purpose != "train" {
        return true;
    }
    access.training.is_none_or(|rule| {
        context.is_some_and(|(project, now)| {
            !rule.project.is_empty()
                && rule.project == project
                && rule.not_before <= now
                && now < rule.expires
        })
    })
}

pub fn attest(
    target: Id,
    scope: &str,
    role: &str,
    context: &str,
    key: &ed25519_dalek::SigningKey,
) -> Result<Document> {
    use ed25519_dalek::Signer;
    let public = PublicKey::from(key.verifying_key()).to_string();
    let msg = signature_message(target, &public, scope, role, context)?;
    Document::new(
        Kind::Attestation,
        &public,
        scope,
        json!({"scheme":"Ed25519","role":role,"context":context,"signature":hex::encode(key.sign(&msg).to_bytes())}),
        vec![link("signed-original", target)],
    )
}
fn signature_message(
    target: Id,
    public: &str,
    scope: &str,
    role: &str,
    context: &str,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&json!([
        "REP-attestation",
        target.to_string(),
        public,
        scope,
        role,
        "Ed25519",
        context
    ]))?)
}
pub fn verify_attestation(
    d: &Document,
    target: Id,
    scope: &str,
    role: &str,
    context: &str,
    trusted: &BTreeSet<PublicKey>,
) -> Result<()> {
    ensure!(
        d.kind == Kind::Attestation && d.one("signed-original")? == target && d.scope == scope,
        "wrong attestation target or scope"
    );
    let key = public_key::verifying_key(&d.subject)?;
    ensure!(
        !d.subject.bytes().any(|byte| byte.is_ascii_uppercase()),
        "noncanonical attestation public key"
    );
    ensure!(
        d.field::<String>("scheme")? == "Ed25519"
            && d.field::<String>("role")? == role
            && d.field::<String>("context")? == context
            && trusted.contains(&key.into()),
        "untrusted credential or context"
    );
    let sig = ed25519_dalek::Signature::from_slice(&hex::decode(d.field::<String>("signature")?)?)?;
    key.verify_strict(
        &signature_message(target, &d.subject, scope, role, context)?,
        &sig,
    )?;
    Ok(())
}
