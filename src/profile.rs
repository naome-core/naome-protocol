mod public_key;
pub use public_key::PublicKey;
pub(crate) mod unique_json;

use crate::wire::{Edge, Id, Record, Term};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &[u8] = include_bytes!("../spec/kits/research-profile.txt");

static RESEARCH: std::sync::LazyLock<Id> = std::sync::LazyLock::new(|| Id::blob(PROFILE));

pub(crate) fn supported_profile(id: Id) -> Option<&'static [u8]> {
    (id == *RESEARCH).then_some(PROFILE)
}

pub const PUBLIC: &[u8] = br#"{"purposes":["read","train"],"version":1}"#;
pub const READ_ONLY: &[u8] = br#"{"purposes":["read"],"version":1}"#;

pub(crate) type RoleKeys = BTreeMap<String, BTreeSet<PublicKey>>;

pub(crate) const RESEARCH_POLICY: &str = "research-policy";
pub(crate) const CALIBRATION_EVENT_IDENTITY: &str = "calibration-event-identity";

// Keep each canonical wire number next to its kind. Reordering the
// declaration cannot change a record's identity.
macro_rules! record_kinds {
    ($($kind:ident = $number:literal,)*) => {
        #[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        #[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
        #[repr(u64)]
        pub enum Kind { $($kind = $number,)* }

        impl Kind {
            pub fn decode(n: u64) -> Result<Self> {
                match n {
                    $($number => Ok(Self::$kind),)*
                    _ => bail!("unknown kind"),
                }
            }
        }
    };
}

record_kinds! {
    Profile = 1,
    Question = 2,
    Plan = 3,
    Occurrence = 4,
    Derivation = 5,
    Claim = 6,
    Argument = 7,
    Assessment = 8,
    Notice = 9,
    Decision = 10,
    Attestation = 11,
    Mapping = 12,
    Manifest = 14,
    Model = 15,
    Calibration = 16,
    Guarantee = 17,
    Projection = 18,
    Policy = 19,
    Descriptor = 23,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Document {
    /// Optional assertion of the research profile ID.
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
    History,
    ReceiptContext,
}

/// Audit links do not participate in source-correction propagation. They
/// cannot independently bind an observation in a scientific program.
pub(crate) fn audit_role(role: &str) -> bool {
    matches!(role, "correction" | "previous-result" | "previous-version")
}

/// Candidate endpoints for discovery. Admission and scope depend on the notice action.
pub(crate) fn notice_endpoint(role: &str) -> bool {
    matches!(role, "target" | "calibration" | "source-version")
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
    fn checked_body(&self) -> Result<impl Serialize + '_> {
        ensure!(
            self.profile
                .is_none_or(|id| supported_profile(id).is_some()),
            "unknown profile"
        );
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
        Ok((&self.subject, &self.scope, &self.fields))
    }

    pub fn encode(&self, access: Id) -> Result<Record> {
        // Public fields can be edited directly after construction.
        let body = unique_json::canonical_bytes(serde_json::to_value(self.checked_body()?)?)?;
        Ok(Record {
            kind: self.kind as u64,
            profile: *RESEARCH,
            access,
            body: Term::Bytes(body),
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
        supported_profile(r.profile).context("unknown profile")?;
        let Term::Bytes(bytes) = &r.body else {
            bail!("invalid research body")
        };
        #[derive(Deserialize)]
        struct Body(
            String,
            String,
            #[serde(deserialize_with = "unique_json::fields")] BTreeMap<String, Value>,
        );
        let Body(subject, scope, fields) = serde_json::from_slice(bytes)?;
        let mut inputs = Vec::with_capacity(r.edges.len());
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
        let d = Self {
            profile: None,
            kind,
            subject,
            scope,
            fields,
            inputs,
        };
        // The envelope and edges are already checked. The unique field reader
        // sorted nested keys and normalized numbers, including exact decimals.
        let mut canonical = Vec::with_capacity(bytes.len());
        serde_json::to_writer(&mut canonical, &d.checked_body()?)?;
        ensure!(canonical == *bytes, "noncanonical research record");
        Ok(d)
    }
    pub(crate) fn dependency_role(&self, link: &Link) -> DependencyRole {
        match link.role.as_str() {
            "reading" | "outcome" | "outcome-input" => DependencyRole::Outcome,
            "previous-version"
                if self.kind == Kind::Profile
                    && self.scope == crate::science::SCOPE
                    && link.qualifier.is_empty() =>
            {
                DependencyRole::History
            }
            role if audit_role(role) => DependencyRole::Audit,
            role if self.kind == Kind::Assessment
                && self.fields.contains_key("original_transcript") =>
            {
                match role {
                    "visible-notice" | "previous-receipt" | "reassessed-from" => {
                        DependencyRole::History
                    }
                    "dependency" | "required-notice" => DependencyRole::ReceiptContext,
                    _ => DependencyRole::Evidence,
                }
            }
            _ => DependencyRole::Evidence,
        }
    }

    /// Comparison history still constrains access. It cannot alone make a
    /// previous use current. Keep recorded dependencies and required notices.
    pub(crate) fn active_links(&self) -> impl Iterator<Item = &Link> {
        self.inputs
            .iter()
            .filter(|edge| self.dependency_role(edge) != DependencyRole::History)
    }

    pub(crate) fn is_premise(&self, edge: &Link) -> bool {
        matches!(
            self.dependency_role(edge),
            DependencyRole::Evidence | DependencyRole::Outcome
        )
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
    pub(crate) fn text_field(&self, key: &str) -> Option<&str> {
        self.fields.get(key)?.as_str()
    }

    /// Optional claim fields constrain a source only when they were declared.
    pub(crate) fn agrees_on(&self, source: &Self, fields: &[impl AsRef<str>]) -> bool {
        fields.iter().map(AsRef::as_ref).all(|key| {
            self.fields
                .get(key)
                .is_none_or(|v| source.fields.get(key) == Some(v))
        })
    }

    pub(crate) fn same_context(&self, other: &Self) -> bool {
        self.subject == other.subject && self.scope == other.scope
    }

    pub(crate) fn role_keys(&self) -> Result<RoleKeys> {
        unique_json::sets(self.raw_field("keys")?).context("invalid keys")
    }

    pub fn one(&self, role: &str) -> Result<Id> {
        self.optional(role)?
            .with_context(|| format!("missing {role}"))
    }

    pub(crate) fn optional(&self, role: &str) -> Result<Option<Id>> {
        let mut r = self.roles(role);
        let id = r.next();
        ensure!(r.next().is_none(), "ambiguous {role}");
        Ok(id)
    }
    /// Borrow an arbitrary JSON subtree without reinterpreting its object keys.
    pub fn raw_field(&self, key: &str) -> Result<&Value> {
        self.fields
            .get(key)
            .with_context(|| format!("missing {key}"))
    }

    /// Serde buffers tagged enums in a format that cannot carry i128.
    /// Keep exact number tokens at the boundary into nested tagged schemas.
    pub fn structured_field<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<T> {
        serde_json::from_reader(serde_json::to_vec(self.raw_field(key)?)?.as_slice())
            .with_context(|| format!("invalid {key}"))
    }

    /// Only omission selects the default. A present null still needs a compatible type.
    pub(crate) fn field_or_default<'a, T: serde::Deserialize<'a> + Default>(
        &'a self,
        key: &str,
    ) -> Result<T> {
        self.fields
            .get(key)
            .map(T::deserialize)
            .transpose()
            .map(Option::unwrap_or_default)
            .with_context(|| format!("invalid {key}"))
    }

    /// Decode a typed field. For arbitrary JSON use [Self::raw_field].
    pub fn field<'a, T: serde::Deserialize<'a>>(&'a self, key: &str) -> Result<T> {
        T::deserialize(self.raw_field(key)?).with_context(|| format!("invalid {key}"))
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

pub(crate) struct ReviewAccess<'a> {
    purpose: crate::review::Purpose,
    project: Option<&'a str>,
    pub(crate) checked_at: u64,
}

impl<'a> ReviewAccess<'a> {
    pub(crate) fn new(purpose: crate::review::Purpose, project: Option<&'a str>) -> Result<Self> {
        ensure!(
            project.is_none() || purpose == crate::review::Purpose::Train,
            "project requires a train grant"
        );
        ensure!(
            project.is_none_or(|name| !name.trim().is_empty()),
            "empty training project"
        );
        let checked_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        Ok(Self {
            purpose,
            project,
            checked_at,
        })
    }
    pub(crate) fn read_only(&self) -> bool {
        self.purpose == crate::review::Purpose::Read
    }
    pub(crate) fn allows(&self, bytes: &[u8]) -> bool {
        if self.read_only() {
            return allows(bytes, "read");
        }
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
