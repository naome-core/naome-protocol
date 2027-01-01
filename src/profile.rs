mod public_key;
pub use public_key::{PublicKey, SIGNATURE_SCHEME, SigningKey};
pub(crate) mod unique_json;

use crate::wire::{Edge, Id, Record, Term};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const PROFILE: &[u8] = include_bytes!("../spec/kits/research-profile.txt");
/// Maximum nested arrays and objects readable by the research JSON decoder.
pub const MAX_JSON_DEPTH: usize = 127;

/// Object keys are literal, including dots, slashes, empty strings and digits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FieldPart {
    Key(String),
    Index(usize),
}

pub(crate) static PROFILE_ID: std::sync::LazyLock<Id> =
    std::sync::LazyLock::new(|| Id::blob(PROFILE));
pub(crate) const MEASUREMENT_PROFILE: &str = "measurement-profile";
pub(crate) const INTEGER_ESTIMATES: &str = "integer-estimates";

/// Bind the research profile's measurement coordinates on a claim or observation.
pub fn measurement_profile() -> Link {
    link(MEASUREMENT_PROFILE, *PROFILE_ID)
}

/// Require label objectives and actions and unsigned integer cost estimates for proposals.
pub fn integer_estimates() -> Link {
    link(INTEGER_ESTIMATES, *PROFILE_ID)
}

pub const PUBLIC: &[u8] = br#"{"purposes":["read"],"version":1}"#;
pub(crate) static PUBLIC_ID: std::sync::LazyLock<Id> =
    std::sync::LazyLock::new(|| Id::blob(PUBLIC));

pub(crate) type RoleKeys = BTreeMap<String, BTreeSet<PublicKey>>;

pub(crate) const RESEARCH_POLICY: &str = "research-policy";
pub(crate) const CALIBRATION_EVENT_IDENTITY: &str = "calibration-event-identity";

pub(crate) const FRESHNESS_SCOPE: &str = "notice-horizon";

// A new record kind needs both a stable wire number and an explicit rule
// for including it in notice discovery before certifying any exclusion.
macro_rules! record_kinds {
    (|$doc:ident| $($kind:ident = $number:literal => $notice:expr,)*) => {
        #[derive(Debug, Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        #[cfg_attr(feature = "cli", derive(clap::ValueEnum))]
        #[repr(u64)]
        pub enum Kind { $($kind = $number,)* }

        impl Document {
            pub(crate) fn notice_kind(&self) -> Option<Kind> {
                let $doc = self;
                match self.kind { $(Kind::$kind => $notice,)* }.then_some(self.kind)
            }
        }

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

record_kinds! { |doc|
    Profile = 1 => false,
    Question = 2 => false,
    Plan = 3 => false,
    Occurrence = 4 => doc.scope == FRESHNESS_SCOPE,
    Derivation = 5 => false,
    Claim = 6 => false,
    Argument = 7 => false,
    Assessment = 8 => doc.text_field("test") == Some(CALIBRATION_EVENT_IDENTITY),
    Notice = 9 => true,
    Decision = 10 => false,
    Attestation = 11 => true,
    Mapping = 12 => false,
    Manifest = 14 => false,
    Calibration = 16 => false,
    Guarantee = 17 => false,
    Projection = 18 => false,
    Policy = 19 => false,
    Descriptor = 23 => false,
}

use unique_json::json_object;

json_object! {
    #[derive(Debug, Clone, PartialEq)]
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
}

json_object! {
    #[derive(Debug, Clone, Eq, PartialEq)]
    pub struct Link {
        pub role: String,
        pub target: Id,
        #[serde(default)]
        pub qualifier: String,
    }
}

/// Audit links do not participate in source-correction propagation. They
/// cannot independently bind an observation in a scientific program.
pub(crate) fn audit_role(role: &str) -> bool {
    matches!(role, "correction" | "previous-result" | "previous-version")
}
pub(crate) fn outcome_role(role: &str) -> bool {
    matches!(role, "reading" | "outcome" | "outcome-input")
}

/// Candidate endpoints for discovery. Admission and scope depend on the notice action.
pub(crate) fn notice_endpoint(role: &str) -> bool {
    matches!(role, "target" | "calibration" | "source-version")
}

impl Document {
    pub(crate) fn measures(&self) -> bool {
        matches!(self.kind, Kind::Claim | Kind::Occurrence)
            && self.unqualified(MEASUREMENT_PROFILE).ok().flatten() == Some(*PROFILE_ID)
    }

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
            self.profile.is_none_or(|id| id == *PROFILE_ID),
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
        // The body tuple and the fields object each occupy one level.
        ensure!(
            self.fields
                .values()
                .all(|v| unique_json::fits_depth(v, MAX_JSON_DEPTH - 2)),
            "research JSON depth exceeded"
        );
        let body = unique_json::canonical_bytes(serde_json::to_value(self.checked_body()?)?)?;
        Ok(Record {
            kind: self.kind as u64,
            profile: *PROFILE_ID,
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
        ensure!(r.profile == *PROFILE_ID, "unknown profile");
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
            inputs.push(qualified_link(role, qualifier, e.target));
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
    /// Decide once per argument whether its witnesses are controlled outcomes.
    /// Both ordinary and concealed inputs remain evidentiary premises.
    pub(crate) fn outcome_test(&self) -> impl Fn(&Link) -> bool {
        let checker = self.kind == Kind::Argument && self.has_role(crate::science::CHECKER_ROLE);
        move |edge| outcome_role(&edge.role) || checker && edge.role == "witness"
    }

    pub(crate) fn has_transcript(&self) -> bool {
        self.kind == Kind::Assessment && self.fields.contains_key("original_transcript")
    }

    pub(crate) fn receipt_context(&self, role: &str) -> bool {
        matches!(role, "dependency" | "required-notice") && self.has_transcript()
    }

    fn receipt_history(&self, role: &str) -> bool {
        matches!(
            role,
            "visible-notice" | "previous-receipt" | "reassessed-from"
        ) && self.has_transcript()
    }

    pub(crate) fn historical(&self, edge: &Link) -> bool {
        self.receipt_history(&edge.role)
            || edge.role == "previous-version"
                && self.kind == Kind::Profile
                && self.scope == crate::science::SCOPE
                && edge.qualifier.is_empty()
    }

    pub(crate) fn audit_inputs(&self) -> impl Iterator<Item = Id> {
        self.inputs
            .iter()
            .filter(|edge| audit_role(&edge.role))
            .map(|edge| edge.target)
    }

    pub(crate) fn has_history(&self) -> bool {
        self.inputs.iter().any(|edge| self.historical(edge))
    }

    /// Comparison history still constrains access. It cannot alone make a
    /// previous use current. Keep recorded dependencies and required notices.
    pub(crate) fn active_links(&self) -> impl Iterator<Item = &Link> {
        self.inputs
            .iter()
            .filter(|edge| self.active_role(&edge.role))
    }

    pub(crate) fn active_role(&self, role: &str) -> bool {
        !audit_role(role) && !self.receipt_history(role)
    }

    /// Keep receipt context for challenges, but use the original links for source selectors.
    pub(crate) fn is_premise(&self, role: &str) -> bool {
        self.active_role(role) && !self.receipt_context(role)
    }

    pub(crate) fn links(&self, role: &str) -> impl Iterator<Item = &Link> {
        self.inputs.iter().filter(move |l| l.role == role)
    }

    pub(crate) fn role_bindings(&self, role: &str) -> BTreeSet<(Id, &str)> {
        self.links(role)
            .map(|l| (l.target, l.qualifier.as_str()))
            .collect()
    }

    pub fn roles<'a>(&'a self, role: &'a str) -> impl Iterator<Item = Id> + 'a {
        self.links(role).map(|l| l.target)
    }
    pub(crate) fn has_role(&self, role: &str) -> bool {
        self.roles(role).next().is_some()
    }
    /// Membership only. Enforce uniqueness or a qualifier separately when required.
    pub(crate) fn links_to(&self, role: &str, target: Id) -> bool {
        self.roles(role).any(|id| id == target)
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

    /// A declaration of release. Scope, custody, cutoff, signatures and
    /// absence of prior exposure require the caller's independent evidence.
    pub(crate) fn released(&self, plan: Id) -> Result<bool> {
        Ok(self.kind == Kind::Occurrence
            && self.one("plan")? == plan
            && self.field::<u64>("sealed")? < self.field::<u64>("released")?
            && self.field::<bool>("concealed")?)
    }

    pub(crate) fn is_research_policy(&self) -> bool {
        // An old key must not silently disable a correction and restore a claim.
        // Inspect only the designated authority sets, never arbitrary research data.
        fn historical_keys(map: &Value) -> bool {
            let Some(roles) = map.as_object() else {
                return false;
            };
            roles
                .values()
                .filter_map(Value::as_array)
                .flatten()
                .filter_map(Value::as_str)
                .any(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        }
        self.kind == Kind::Policy
            && self.scope == RESEARCH_POLICY
            && !["keys", "foreign_calibration_keys"]
                .iter()
                .any(|name| self.fields.get(*name).is_some_and(historical_keys))
            && !self
                .fields
                .get("input_correction_keys")
                .and_then(Value::as_object)
                .is_some_and(|scopes| scopes.values().any(historical_keys))
    }

    pub(crate) fn role_keys(&self) -> Result<RoleKeys> {
        unique_json::sets(self.raw_field("keys")?).context("invalid keys")
    }

    pub fn one(&self, role: &str) -> Result<Id> {
        self.optional(role)?
            .with_context(|| format!("missing {role}"))
    }

    pub(crate) fn optional_link(&self, role: &str) -> Result<Option<&Link>> {
        let mut edges = self.links(role);
        let edge = edges.next();
        ensure!(edges.next().is_none(), "ambiguous {role}");
        Ok(edge)
    }
    pub(crate) fn optional(&self, role: &str) -> Result<Option<Id>> {
        Ok(self.optional_link(role)?.map(|e| e.target))
    }
    /// A single optional binding with no selector or parameter name.
    pub(crate) fn unqualified(&self, role: &str) -> Result<Option<Id>> {
        let edge = self.optional_link(role)?;
        ensure!(
            edge.is_none_or(|e| e.qualifier.is_empty()),
            "ambiguous {role}"
        );
        Ok(edge.map(|e| e.target))
    }

    /// Borrow an arbitrary JSON subtree without reinterpreting its object keys.
    pub fn raw_field(&self, key: &str) -> Result<&Value> {
        self.fields
            .get(key)
            .with_context(|| format!("missing {key}"))
    }

    /// Resolve a field path without converting object keys to array indices.
    pub fn field_at(&self, path: &[FieldPart]) -> Option<&Value> {
        let (FieldPart::Key(first), tail) = path.split_first()? else {
            return None;
        };
        let mut value = self.fields.get(first)?;
        for part in tail {
            value = match part {
                FieldPart::Key(key) => value.as_object()?.get(key)?,
                FieldPart::Index(i) => value.as_array()?.get(*i)?,
            };
        }
        Some(value)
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
        self.optional_field(key).map(Option::unwrap_or_default)
    }

    /// Missing and present-but-invalid fields always have distinct outcomes.
    pub(crate) fn optional_field<'a, T: serde::Deserialize<'a>>(
        &'a self,
        key: &str,
    ) -> Result<Option<T>> {
        self.fields
            .get(key)
            .map(T::deserialize)
            .transpose()
            .with_context(|| format!("invalid {key}"))
    }

    /// Decode a typed field. For arbitrary JSON use [Self::raw_field].
    pub fn field<'a, T: serde::Deserialize<'a>>(&'a self, key: &str) -> Result<T> {
        T::deserialize(self.raw_field(key)?).with_context(|| format!("invalid {key}"))
    }
}
pub fn link(role: &str, target: Id) -> Link {
    qualified_link(role, "", target)
}

/// Bind a name or locator to one use of a target, preserving its exact text.
pub fn qualified_link(role: &str, qualifier: impl Into<String>, target: Id) -> Link {
    Link {
        role: role.into(),
        target,
        qualifier: qualifier.into(),
    }
}
json_object! {
    pub(crate) struct Access {
        version: u8,
        purposes: Vec<String>,
    }
}

impl Access {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let policy: Self = serde_json::from_slice(bytes)?;
        // A retired purpose invalidates the descriptor, including any
        // accompanying grants. Never reinterpret it as a custom purpose.
        ensure!(
            policy.version == 1 && !policy.purposes.iter().any(|p| p == "train"),
            "unsupported access descriptor"
        );
        Ok(policy)
    }

    pub(crate) fn check_projection(requested: &[u8], sources: &[u8]) -> Result<()> {
        let grant = Self::parse(requested)?;
        ensure!(
            !grant.purposes.is_empty()
                && grant.purposes.iter().all(|p| p == "read")
                && allows(sources, "read"),
            "projection grant exceeds source permissions"
        );
        Ok(())
    }
}

pub fn allows(bytes: &[u8], purpose: &str) -> bool {
    Access::parse(bytes).is_ok_and(|policy| policy.purposes.iter().any(|p| p == purpose))
}

/// Point disclosures authorize only an ordinary read. Evidence review
/// requires a grant at the review cut, including for every payload block.
#[derive(Clone, Copy)]
pub(crate) enum AccessUse<'a> {
    Purpose(&'a str),
    ReviewRead,
}

impl<'a> AccessUse<'a> {
    pub(crate) fn accepts_point(self) -> bool {
        matches!(self, Self::Purpose("read"))
    }

    pub(crate) fn purpose(self) -> &'a str {
        match self {
            Self::Purpose(name) => name,
            Self::ReviewRead => "read",
        }
    }
}

pub fn attest(
    target: Id,
    scope: &str,
    role: &str,
    context: &str,
    key: &SigningKey,
) -> Result<Document> {
    let public = key.verifying_key().to_string();
    let msg = signature_message(target, &public, scope, role, context, SIGNATURE_SCHEME)?;
    Document::new(
        Kind::Attestation,
        &public,
        scope,
        json!({"scheme":SIGNATURE_SCHEME,"role":role,"context":context,"signature":key.sign(&msg)?}),
        vec![link("signed-original", target)],
    )
}
fn signature_message(
    target: Id,
    public: &str,
    scope: &str,
    role: &str,
    context: &str,
    scheme: &str,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&json!([
        "REP-attestation",
        target.to_string(),
        public,
        scope,
        role,
        scheme,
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
    d.verify_signature(target, scope, role, context, Some(trusted))
        .map(drop)
}

impl Document {
    /// Identify a genuine research attestation. Discovery can report its signer
    /// without admitting it. Evaluation supplies the recipient's trusted keys.
    pub(crate) fn attested_by(
        &self,
        target: Id,
        scope: &str,
        role: &str,
        trusted: Option<&BTreeSet<PublicKey>>,
    ) -> Result<PublicKey> {
        self.verify_signature(target, scope, role, RESEARCH_POLICY, trusted)
    }

    pub(crate) fn verify_signature(
        &self,
        target: Id,
        scope: &str,
        role: &str,
        context: &str,
        trusted: Option<&BTreeSet<PublicKey>>,
    ) -> Result<PublicKey> {
        ensure!(
            self.kind == Kind::Attestation
                && self.one("signed-original")? == target
                && self.scope == scope,
            "wrong attestation target or scope"
        );
        let signer = PublicKey::canonical(&self.subject)?;
        ensure!(
            self.field::<&str>("scheme")? == SIGNATURE_SCHEME
                && self.field::<&str>("role")? == role
                && self.field::<&str>("context")? == context
                && trusted.is_none_or(|keys| keys.contains(&signer)),
            "untrusted credential or context"
        );
        signer.verify(
            &signature_message(
                target,
                &self.subject,
                scope,
                role,
                context,
                SIGNATURE_SCHEME,
            )?,
            self.field("signature")?,
        )?;
        Ok(signer)
    }

    /// Check the archived statement alone. Grants no authority and proves no signing time.
    pub fn verify_archived_signature(&self) -> Result<SignatureKind> {
        let target = self.one("signed-original")?;
        let role = self.field("role")?;
        let context = self.field("context")?;
        let scheme = self.field::<&str>("scheme")?;
        if scheme != "Ed25519" {
            self.verify_signature(target, &self.scope, role, context, None)?;
            return Ok(SignatureKind::MlDsa44V1);
        }
        ensure!(
            self.kind == Kind::Attestation && !self.subject.bytes().any(|b| b.is_ascii_uppercase()),
            "invalid historical signer"
        );
        let mut bytes = [0; 32];
        hex::decode_to_slice(&self.subject, &mut bytes)?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)?;
        let mut signature = [0; 64];
        hex::decode_to_slice(self.field::<&str>("signature")?, &mut signature)?;
        key.verify_strict(
            &signature_message(target, &self.subject, &self.scope, role, context, scheme)?,
            &ed25519_dalek::Signature::from_bytes(&signature),
        )?;
        Ok(SignatureKind::HistoricalEd25519)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureKind {
    HistoricalEd25519,
    MlDsa44V1,
}
