use crate::{
    profile::{Document, Kind, PublicKey, RESEARCH_POLICY, verify_attestation},
    store::{Archive, Snapshot},
    wire::Id,
};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub attempt: String,
    pub actor: String,
    pub subject: String,
    pub operation: String,
    pub decision: Id,
    pub authority: Id,
    pub signature: Id,
    #[serde(deserialize_with = "crate::profile::unique_json::named")]
    pub costs: BTreeMap<String, u64>,
}
#[derive(Debug, Serialize, PartialEq, Eq)]
pub enum Dispatch {
    Reserved,
    AlreadyRecorded {
        state: String,
        witness: Option<String>,
    },
}

/// Resource and revocation decisions made by the reservation ledger.
#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum ReservationRejection {
    AuthorityRevoked,
    AuthorityQuotaExceeded { resource: String },
    SharedResourceUnavailable { resource: String },
}

impl std::fmt::Display for ReservationRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AuthorityRevoked => "authority revoked",
            Self::AuthorityQuotaExceeded { .. } => "authority quota exceeded",
            Self::SharedResourceUnavailable { .. } => "shared resource unavailable",
        })
    }
}

impl std::error::Error for ReservationRejection {}

#[derive(Serialize)]
pub struct ReadbackAttestation {
    pub id: Id,
    pub signer: PublicKey,
    pub signature_valid: bool,
    /// None until the recipient supplies its trusted readback keys for this question.
    pub signer_trusted: Option<bool>,
}

impl ReadbackAttestation {
    pub(crate) fn verify(
        id: Id,
        document: &Document,
        target: Id,
        scope: &str,
        required_keys: Option<&BTreeSet<PublicKey>>,
    ) -> Result<Self> {
        let signer: PublicKey = document.subject.parse()?;
        let declared;
        let keys = match required_keys {
            Some(keys) => keys,
            None => {
                declared = BTreeSet::from([signer]);
                &declared
            }
        };
        verify_attestation(document, target, scope, "readback", RESEARCH_POLICY, keys)?;
        Ok(Self {
            id,
            signer,
            signature_valid: true,
            signer_trusted: required_keys.map(|_| true),
        })
    }
}

#[derive(Serialize)]
pub struct ReconciledReadback {
    pub execution_status: String,
    pub occurrence: Id,
    pub attestation: ReadbackAttestation,
}

impl Document {
    pub(crate) fn check_reported_action(
        &self,
        operation: &str,
        planned_descriptor: impl FnOnce() -> Result<Id>,
    ) -> Result<()> {
        if let Some(reported) = self.fields.get("operation") {
            ensure!(
                reported.as_str() == Some(operation),
                "readback operation differs from reservation"
            );
        }
        if operation == "verify-payload" && self.roles("descriptor").next().is_some() {
            ensure!(
                self.one("descriptor")? == planned_descriptor()?,
                "readback descriptor differs from plan"
            );
        }
        Ok(())
    }
}

impl Archive {
    /// Stable identity of the single writable ledger for locally allocated resources.
    pub fn reservation_ledger(&self) -> Result<String> {
        Ok(self.db.query_row(
            "SELECT id FROM reservation_ledger WHERE singleton=1",
            [],
            |row| row.get(0),
        )?)
    }

    /// An operator configures the shared pool once. A retry cannot replenish capacity.
    pub fn resource(&self, unit: &str, capacity: u64) -> Result<()> {
        ensure!(!unit.is_empty(), "empty unit");
        self.db.execute(
            "INSERT INTO limits VALUES(?,?)",
            params![unit, i64::try_from(capacity)?],
        )?;
        Ok(())
    }
    /// Commit this reservation before invoking the facility. A restart leaves an ambiguous reservation closed to redispatch.
    pub fn reserve(
        &mut self,
        s: &Snapshot,
        r: &Request,
        keys: &BTreeSet<PublicKey>,
        now: u64,
    ) -> Result<Dispatch> {
        self.reserve_checked(s, r, keys, now, |_| Ok(()))
    }
    pub(crate) fn reserve_checked(
        &mut self,
        s: &Snapshot,
        r: &Request,
        keys: &BTreeSet<PublicKey>,
        now: u64,
        before_dispatch: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<Dispatch> {
        ensure!(
            !r.attempt.is_empty() && !r.costs.is_empty(),
            "empty attempt or resource request"
        );
        let bytes = serde_json::to_vec(r)?;
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let old: Option<(Vec<u8>, String, Option<String>)> = tx
            .query_row(
                "SELECT request,state,witness FROM attempts WHERE id=?",
                [&r.attempt],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        if let Some((old, state, witness)) = old {
            ensure!(
                old == bytes,
                "attempt identifier reused for a different request"
            );
            if r.operation == "verify-payload" && state == "not-executed" {
                let id = witness
                    .as_deref()
                    .context("missing non-execution witness")?
                    .parse()?;
                // A retry can use the original dispatch horizon, which predates its witness.
                let report = if s.objects.contains(&id) {
                    self.read(s, id, "read")?
                } else {
                    self.read_local(id)?
                };
                ensure!(
                    self.readback_state(r, &report)? == state,
                    "stored readback state differs from witness"
                );
            }
            return Ok(Dispatch::AlreadyRecorded { state, witness });
        }
        let a = self.read_public(s, r.authority)?;
        ensure!(
            a.kind == Kind::Authority
                && a.subject == r.subject
                && a.field::<String>("actor")? == r.actor
                && a.field::<String>("operation")? == r.operation,
            "authority scope mismatch"
        );
        verify_attestation(
            &self.read_public(s, r.signature)?,
            r.authority,
            &a.scope,
            "executor",
            RESEARCH_POLICY,
            keys,
        )?;
        ensure!(
            a.field::<String>("reservation_ledger")? == self.reservation_ledger()?,
            "authority belongs to a different reservation ledger"
        );
        let [begin, end]: [u64; 2] = a.field("valid")?;
        ensure!(
            begin <= now && now <= end,
            "authority outside validity period"
        );
        let d = self.read_public(s, r.decision)?;
        ensure!(
            d.kind == Kind::Decision
                && d.subject == r.subject
                && d.scope == a.scope
                && d.one("authority")? == r.authority
                && d.field::<String>("attempt")? == r.attempt
                && d.field::<String>("operation")? == r.operation,
            "decision mismatch"
        );
        let max: BTreeMap<String, u64> = a.field("ceilings")?;
        let revoked: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM revocations WHERE authority=?)",
            [r.authority.to_string()],
            |row| row.get(0),
        )?;
        ensure!(!revoked, ReservationRejection::AuthorityRevoked);
        let mut spent = tx.prepare_cached(
            "SELECT spent FROM rep_attempt_spend WHERE authority=? AND resource=?",
        )?;
        let authority = r.authority.to_string();
        for (unit, &cost) in &r.costs {
            let prior: i64 = spent
                .query_row(params![authority, unit], |row| row.get(0))
                .optional()?
                .unwrap_or(0);
            let total = u128::from(u64::try_from(prior)?) + u128::from(cost);
            ensure!(
                cost > 0 && max.get(unit).is_some_and(|&cap| total <= u128::from(cap)),
                ReservationRejection::AuthorityQuotaExceeded {
                    resource: unit.clone()
                }
            );
            let unavailable = || ReservationRejection::SharedResourceUnavailable {
                resource: unit.clone(),
            };
            let cost = i64::try_from(cost).map_err(|_| unavailable())?;
            ensure!(
                tx.execute(
                    "UPDATE limits SET capacity=capacity-? WHERE resource=? AND capacity>=?",
                    params![cost, unit, cost]
                )? == 1,
                unavailable()
            );
        }
        drop(spent);
        before_dispatch(self)?;
        tx.execute(
            "INSERT INTO attempts(id,request,state) VALUES(?,?,'execution-unknown')",
            params![r.attempt, bytes],
        )?;
        tx.commit()?;
        Ok(Dispatch::Reserved)
    }
    pub fn revoke(&self, authority: Id) -> Result<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO revocations VALUES(?)",
            [authority.to_string()],
        )?;
        Ok(())
    }
    /// Check a witness against the decision already authenticated by this ledger.
    fn readback_state(&self, req: &Request, d: &Document) -> Result<String> {
        let decision = self.read_local(req.decision)?;
        ensure!(
            d.kind == Kind::Occurrence
                && d.subject == req.subject
                && d.scope == decision.scope
                && d.field::<String>("attempt")? == req.attempt
                && d.one("decision")? == req.decision,
            "wrong readback"
        );
        let state: String = d.field("execution")?;
        d.check_reported_action(&req.operation, || {
            self.read_local(decision.one("plan")?)?.one("descriptor")
        })?;
        ensure!(
            ["observed", "not-executed"].contains(&state.as_str()),
            "invalid readback"
        );
        if req.operation == "verify-payload" {
            d.payload_check_result(&state)?;
        }
        Ok(state)
    }

    pub fn reconcile_attempt(
        &self,
        s: &Snapshot,
        attempt: &str,
        occurrence: Id,
        signature: Id,
        keys: &BTreeSet<PublicKey>,
    ) -> Result<ReconciledReadback> {
        self.reconcile_with(attempt, occurrence, signature, keys, |id| {
            self.read(s, id, "read")
        })
    }

    pub(crate) fn reconcile_with(
        &self,
        attempt: &str,
        occurrence: Id,
        signature: Id,
        keys: &BTreeSet<PublicKey>,
        read: impl Fn(Id) -> Result<Document>,
    ) -> Result<ReconciledReadback> {
        let input: Vec<u8> =
            self.db
                .query_row("SELECT request FROM attempts WHERE id=?", [attempt], |r| {
                    r.get(0)
                })?;
        let req: Request = serde_json::from_slice(&input)?;
        let d = read(occurrence)?;
        let state = self.readback_state(&req, &d)?;
        let attestation = ReadbackAttestation::verify(
            signature,
            &read(signature)?,
            occurrence,
            &d.scope,
            Some(keys),
        )?;
        let updated = self.db.execute(
            "UPDATE attempts SET state=?,witness=? WHERE id=? AND (witness IS NULL OR witness=?)",
            params![
                state,
                occurrence.to_string(),
                attempt,
                occurrence.to_string()
            ],
        )?;
        if updated == 0 {
            bail!("conflicting readbacks require investigation")
        }
        Ok(ReconciledReadback {
            execution_status: state,
            occurrence,
            attestation,
        })
    }
}
