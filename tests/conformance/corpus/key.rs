//! Expectations are authored without calling assess. Decode the finished
//! entries through the public SuiteKey format before writing the catalogue.
use crate::support::fixture::RESEARCH_POLICY;
use anyhow::{Context, Result, ensure};
use naome_protocol::{
    conformance::{Case, Cases, SuiteKey},
    evaluation::{OpenTaskKey, Query, ReceiptBranch, SourceUse, Standing, Status, WarrantBasis},
    profile::{Document, Kind, PublicKey, verify_attestation},
    store::{Archive, Snapshot},
    wire::Id,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufWriter, Write},
    path::Path,
};

pub(super) fn task(code: &str, argument: Option<Id>, inputs: &[Id]) -> OpenTaskKey {
    OpenTaskKey {
        code: code.into(),
        argument,
        inputs: inputs.iter().copied().collect(),
        condition: None,
        criterion: None,
        authority: None,
    }
}

pub(super) fn criterion(code: &str, argument: Id, inputs: &[Id], name: &str) -> OpenTaskKey {
    OpenTaskKey {
        criterion: Some(name.into()),
        ..task(code, Some(argument), inputs)
    }
}

pub(super) fn save_json(path: &Path, data: &impl Serialize) -> Result<()> {
    let file = File::create_new(path)?;
    let mut writer = BufWriter::new(file);
    serde_json::to_writer(&mut writer, data)?;
    writer.flush()?;
    Ok(())
}

pub(super) struct AdjudicatedCase<'a> {
    pub name: &'a str,
    pub query: &'a Query,
    pub verdict: &'a str,
    pub checks: Vec<RequiredCheck>,
    pub tasks: Vec<OpenTaskKey>,
    pub arguments: Vec<ExpectedArgument>,
}

impl<'a> AdjudicatedCase<'a> {
    /// A single argument supplies the entire expected verdict. Check-only
    /// cases have a score but no standing on the argument.
    pub(super) fn single(
        name: &'a str,
        query: &'a Query,
        verdict: &'a str,
        method: &str,
        basis: WarrantBasis,
        checks: Vec<RequiredCheck>,
        tasks: Vec<OpenTaskKey>,
    ) -> Result<Self> {
        ensure!(
            query.arguments.len() == 1,
            "expected exactly one fixture argument"
        );
        let result = match verdict {
            "pass" | "fail" | "fail+pass" => None,
            _ => Some(Standing::deserialize(Value::from(verdict))?),
        };
        let expected = ExpectedArgument::new(query.arguments[0], method, basis, result);
        Ok(Self {
            name,
            query,
            verdict,
            checks,
            tasks,
            arguments: vec![expected],
        })
    }

    pub(super) fn required_sources(
        mut self,
        record: Id,
        sources: impl IntoIterator<Item = Id>,
    ) -> Self {
        self.arguments[0].source_required = true;
        self.sources(record, sources)
    }

    pub(super) fn sources(mut self, record: Id, sources: impl IntoIterator<Item = Id>) -> Self {
        self.arguments[0].add_sources(record, sources);
        self
    }
}

pub(super) fn add_adjudicated_archive<'a>(
    dir: &Path,
    family: &str,
    name: &str,
    archive: &Archive,
    view: &Snapshot,
    entries: impl IntoIterator<Item = AdjudicatedCase<'a>>,
    (cases, key): (&mut Cases, &mut SuiteKey),
) -> Result<()> {
    let head = view.id()?;
    let file = format!("{name}.nao");
    archive.extract(
        head,
        dir.join(&file),
        &Default::default(),
        Default::default(),
    )?;
    // These suites have full public record coverage. Fail on any unreadable
    // record instead of inferring an empty set of notices from a gap.
    let mut notices = BTreeSet::new();
    let mut signatures = Vec::new();
    for &id in view.objects.iter().filter(|id| id.is_record()) {
        let doc = archive.read(view, id, "read")?;
        match doc.kind {
            Kind::Notice => {
                notices.insert(id);
            }
            Kind::Attestation => signatures.push((id, doc)),
            _ => {}
        }
    }
    for case in entries {
        let id = format!("{name}/{}", case.name);
        ensure!(!cases.contains_key(&id), "duplicate case ID: {id}");
        cases.insert(
            id.clone(),
            Case {
                family: family.to_owned(),
                archive: file.clone(),
                head,
                query: case.query.clone(),
            },
        );
        let mut arguments = case.arguments;
        for argument in &mut arguments {
            argument.bind_witnesses(archive, view, &signatures, case.query.policy, &case.checks)?;
        }
        let entry = json!({
            "verdict": case.verdict,
            "head": head,
            "visible_notices": notices,
            "notice_classifications": {},
            "checks": case.checks,
            "tasks": case.tasks,
            "arguments": arguments,
        });
        key.insert(id, serde_json::from_value(entry)?);
    }
    Ok(())
}

/// An independently specified observation in the checks for one submitted argument.
#[derive(Serialize)]
pub(super) struct RequiredCheck {
    argument: Id,
    test: String,
    status: Status,
    inputs: Vec<Id>,
    /// Scientific values this check contributes to its argument's branch range.
    branches: Vec<ReceiptBranch>,
}

impl RequiredCheck {
    pub(super) fn new(
        argument: Id,
        test: impl Into<String>,
        status: Status,
        inputs: Vec<Id>,
    ) -> Self {
        Self {
            argument,
            test: test.into(),
            status,
            inputs,
            branches: Vec::new(),
        }
    }

    pub(super) fn observation(
        argument: Id,
        rule: Id,
        value: bool,
        operations: usize,
        sources: impl Iterator<Item = (Id, Id)>,
        diagnostic: Value,
    ) -> Result<Self> {
        let sources = sources.collect::<BTreeSet<_>>();
        let calculation = serde_json::json!({"value":{"type":"truth","value":value},"definitions":[rule],"sources":sources,"operations":operations,"derivations":{}});
        Self::new(
            argument,
            naome_protocol::science::METHOD,
            Status::Pass,
            vec![argument, rule],
        )
        .with_branches(vec![
            diagnostic,
            serde_json::json!({"calculation":calculation}),
        ])
    }

    pub(super) fn with_branches(mut self, branches: Vec<Value>) -> Result<Self> {
        self.branches = serde_json::from_value(Value::Array(branches))?;
        Ok(self)
    }
}
#[derive(Serialize)]
pub(super) struct ExpectedArgument {
    id: Id,
    method: String,
    basis: WarrantBasis,
    result: Option<Standing>,
    conditional_result: Option<Standing>,
    source_required: bool,
    /// Adjudicated citations. When citations are optional, a report may name any subset.
    sources: BTreeSet<SourceUse>,
    /// Required scientific tests that passed without a citation.
    uncited_required_tests: BTreeSet<String>,
    applicable_notices: Vec<ExpectedNotice>,
    reviews: Vec<ExpectedReview>,
}

impl ExpectedArgument {
    pub(super) fn new(id: Id, method: &str, basis: WarrantBasis, result: Option<Standing>) -> Self {
        Self {
            id,
            method: method.into(),
            basis,
            result,
            conditional_result: None,
            source_required: false,
            sources: BTreeSet::new(),
            uncited_required_tests: BTreeSet::new(),
            applicable_notices: Vec::new(),
            reviews: Vec::new(),
        }
    }

    pub(super) fn with_required_sources(
        mut self,
        record: Id,
        sources: impl IntoIterator<Item = Id>,
    ) -> Self {
        self.source_required = true;
        self.add_sources(record, sources);
        self
    }

    fn add_sources(&mut self, record: Id, sources: impl IntoIterator<Item = Id>) {
        self.sources.extend(
            sources
                .into_iter()
                .map(|source| SourceUse { record, source }),
        );
    }
}

#[derive(Serialize)]
pub(super) struct ExpectedNotice {
    notice: Id,
    report: Option<Id>,
    signatures: BTreeSet<Id>,
}

#[derive(Serialize)]
pub(super) struct ExpectedReview {
    review: Id,
    profile: Id,
    condition: Option<Id>,
    criterion: String,
    status: Status,
    polarity: String,
    signatures: BTreeSet<Id>,
}

impl ExpectedArgument {
    /// Fixture authors select the signed checks. Recover their witnesses from the
    /// selected snapshot and policy without running the evaluator.
    pub(super) fn bind_witnesses(
        &mut self,
        archive: &Archive,
        view: &Snapshot,
        attestations: &[(Id, Document)],
        policy: Id,
        checks: &[RequiredCheck],
    ) -> Result<()> {
        let read = |id| archive.read(view, id, "read");
        let signatures = |id, scope: &str, role: &str| -> Result<BTreeSet<Id>> {
            let keys: BTreeMap<String, BTreeSet<PublicKey>> = read(policy)?.field("keys")?;
            let trusted = keys.get(role).context("missing adjudicated authority")?;
            let admitted: BTreeSet<_> = attestations
                .iter()
                .filter_map(|(signature, doc)| {
                    verify_attestation(doc, id, scope, role, RESEARCH_POLICY, trusted)
                        .is_ok()
                        .then_some(*signature)
                })
                .collect();
            ensure!(
                !admitted.is_empty(),
                "missing adjudicated signature for {id}"
            );
            Ok(admitted)
        };
        for check in checks
            .iter()
            .filter(|c| c.argument == self.id && c.status == Status::Pass)
        {
            match (check.test.as_str(), check.inputs.as_slice()) {
                ("notice authority", &[notice, report]) => {
                    let original = read(notice)?;
                    ensure!(
                        original.one("evidence")? == report,
                        "wrong calibration report"
                    );
                    self.applicable_notices.push(ExpectedNotice {
                        notice,
                        report: Some(report),
                        signatures: signatures(notice, &original.scope, "calibration")?,
                    });
                }
                ("scoped notice", &[notice]) => {
                    self.applicable_notices.push(ExpectedNotice {
                        notice,
                        report: None,
                        signatures: signatures(notice, &read(notice)?.scope, "notice")?,
                    });
                }
                ("review signature", &[review]) => {
                    let judgement = read(review)?;
                    let profile = judgement.one("warrant-profile")?;
                    let declaration = read(profile)?;
                    let argument = read(self.id)?;
                    ensure!(
                        argument.one("warrant-profile")? == profile
                            && argument.roles("review").any(|id| id == review),
                        "review is outside its adjudicated argument"
                    );
                    let condition = judgement.roles("condition").next();
                    let polarity = match condition {
                        None => declaration.field("polarity")?,
                        Some(id) => declaration
                            .inputs
                            .iter()
                            .find(|edge| edge.role == "alternative" && edge.target == id)
                            .context("missing adjudicated review condition")?
                            .qualifier
                            .clone(),
                    };
                    self.reviews.push(ExpectedReview {
                        review,
                        profile,
                        condition,
                        criterion: judgement.field("criterion")?,
                        status: judgement.field("status")?,
                        polarity,
                        signatures: signatures(
                            review,
                            &judgement.scope,
                            &declaration.field::<String>("reviewer_role")?,
                        )?,
                    });
                }
                ("notice authority" | "scoped notice" | "review signature", _) => {
                    anyhow::bail!("invalid input list for {}", check.test)
                }
                _ => {}
            }
        }
        Ok(())
    }
}
