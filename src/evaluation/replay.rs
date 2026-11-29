use super::{
    Assessment, OpenTask, Query, ReadInventory, Receipt, Standing, assess_with_inventory,
    check_receipt_budget, receipt_document,
};
use crate::{
    profile::{Document, Kind, PUBLIC},
    store::{Archive, ByteBudget, InventoryReader, Snapshot},
    wire::Id,
};
use anyhow::{Result, ensure};
use rusqlite::{Transaction, TransactionBehavior};
use serde::Serialize;
use std::collections::BTreeSet;

#[derive(Serialize)]
pub struct ReceiptReplay {
    pub id: Id,
    pub head: Id,
    pub evaluator: String,
    pub matches: bool,
    pub recorded_standing: Option<Standing>,
    pub replayed: Receipt,
}

#[derive(Serialize)]
pub struct Reassessment {
    pub previous: Id,
    pub previous_head: Id,
    pub previous_standing: Option<Standing>,
    pub head: Id,
    pub id: Id,
    pub receipt: Receipt,
    pub new_obligations: BTreeSet<String>,
    pub cleared_obligations: BTreeSet<String>,
    /// Absent if the older receipt has no recoverable structured task attribution.
    pub new_open_tasks: Option<BTreeSet<OpenTask>>,
    pub cleared_open_tasks: Option<BTreeSet<OpenTask>>,
}

pub(crate) struct RebuiltReceipt {
    pub(crate) receipt: Receipt,
    pub(crate) bytes_left: ByteBudget,
    identity: Id,
    historical_public_identity: Id,
}

impl RebuiltReceipt {
    pub(crate) fn matches(&self, id: Id) -> bool {
        self.identity == id || self.historical_public_identity == id
    }
}

pub(crate) fn rebuild_receipt(
    store: &Archive,
    historical: &Snapshot,
    pinned_head: Id,
    query: &Query,
    recorded: &Document,
    inventory: &mut ReadInventory,
    audit_public_id: Option<Id>,
) -> Result<RebuiltReceipt> {
    ensure!(
        historical.id()? == pinned_head,
        "receipt horizon differs from the pinned head"
    );
    let Assessment {
        receipt,
        mut bytes_left,
        ..
    } = assess_with_inventory(store, historical, query, inventory)?;
    let predecessor = recorded
        .roles("reassessed-from")
        .next()
        .map(|_| recorded.one("reassessed-from"))
        .transpose()?;
    if let Some(predecessor) = predecessor {
        let prior = saved_assessment(store, historical, predecessor)?;
        ensure!(
            prior.field::<Query>("original_query")?.target == query.target,
            "reassessment predecessor covers another target"
        );
    }
    let view = InventoryReader::materialized(store, historical);
    let mut document = receipt_document(&view, pinned_head, query, &receipt, predecessor)?;
    // Replay the original encoding when auditing a receipt written before structured tasks.
    if recorded
        .fields
        .get("original_transcript")
        .and_then(|value| value.get("open_tasks"))
        .is_none()
    {
        document
            .fields
            .get_mut("original_transcript")
            .and_then(|value| value.as_object_mut())
            .expect("receipt_document emits an object transcript")
            .remove("open_tasks");
    }
    // The earlier public writer needs only the replayed content for an identity
    // audit. Issuing a derivative always checks the source grants within budget.
    let mut expected = document.encode(Id::blob(PUBLIC))?;
    let historical_public_identity = Id::record(&expected.encode());
    let identity = if audit_public_id == Some(historical_public_identity) {
        historical_public_identity
    } else {
        let acl = view.access_for_derivative(&document, &mut bytes_left, None)?;
        if acl == PUBLIC {
            historical_public_identity
        } else {
            expected.access = Id::blob(&acl);
            Id::record(&expected.encode())
        }
    };
    Ok(RebuiltReceipt {
        receipt,
        bytes_left,
        identity,
        historical_public_identity,
    })
}

fn saved_assessment(archive: &Archive, view: &Snapshot, receipt: Id) -> Result<Document> {
    assessment_document(archive.read(view, receipt, "read")?)
}

fn assessment_document(document: Document) -> Result<Document> {
    ensure!(
        document.kind == Kind::Assessment,
        "expected an assessment receipt"
    );
    super::require_evaluator(&document.field::<String>("evaluator")?)?;
    Ok(document)
}

impl Archive {
    /// Rebuild a source receipt in the selected custody view before issuing a derivative.
    pub(crate) fn verified_receipt(
        &self,
        view: &Snapshot,
        id: Id,
    ) -> Result<(Document, Snapshot, RebuiltReceipt)> {
        let recorded = saved_assessment(self, view, id)?;
        let query: Query = recorded.field("original_query")?;
        check_receipt_budget(&query)?;
        let head = recorded.one("snapshot")?;
        let historical = self.receipt_horizon(view, head)?;
        let rebuilt = rebuild_receipt(
            self,
            &historical,
            head,
            &query,
            &recorded,
            &mut ReadInventory::default(),
            None,
        )?;
        ensure!(
            rebuilt.matches(id),
            "receipt fields or dependencies do not replay; reassessment required"
        );
        Ok((recorded, historical, rebuilt))
    }

    /// Re-run the recorded evaluator with its saved limits on the original evidence horizon.
    pub fn replay_assessment(&self, view: &Snapshot, id: Id) -> Result<ReceiptReplay> {
        self.replay_receipt(Some(InventoryReader::materialized(self, view)), id)
    }

    #[cfg(feature = "cli")]
    pub(crate) fn replay_assessment_at(&self, head: Id, id: Id) -> Result<ReceiptReplay> {
        self.with_read_view(|| {
            let header = self.snapshot_header(self.selected_search_id(Some(head))?)?;
            let view = InventoryReader::paged(self, header.manifest);
            self.replay_receipt(Some(view), id)
        })
    }

    /// Replay a local receipt against its independently admitted original horizon.
    pub fn replay_local_assessment(&self, id: Id) -> Result<ReceiptReplay> {
        self.replay_receipt(None, id)
    }

    fn replay_receipt(
        &self,
        mut view: Option<InventoryReader<'_>>,
        id: Id,
    ) -> Result<ReceiptReplay> {
        self.with_read_view(|| {
            let recorded = match view.as_mut() {
                Some(view) => assessment_document(view.read(id)?)?,
                None => assessment_document(self.read_with(id, |key| self.resolve_local(key))?)?,
            };
            let evaluator: String = recorded.field("evaluator")?;
            let query = recorded.field("original_query")?;
            check_receipt_budget(&query)?;
            let head = recorded.one("snapshot")?;
            let historical = match view.as_mut() {
                Some(view) => self.receipt_horizon_in(view, head)?,
                None => self.local_receipt_horizon(head)?,
            };
            let replay = rebuild_receipt(
                self,
                &historical,
                head,
                &query,
                &recorded,
                &mut ReadInventory::default(),
                Some(id),
            )?;
            Ok(ReceiptReplay {
                id,
                head,
                evaluator,
                matches: replay.matches(id),
                recorded_standing: recorded.field("result")?,
                replayed: replay.receipt,
            })
        })
    }

    /// Evaluate the saved query on an explicitly selected snapshot and retain the successor receipt.
    pub fn reassess(
        &self,
        head: Id,
        previous: Id,
        arguments: &[Id],
        current_at: Option<u64>,
    ) -> Result<Reassessment> {
        let tx = Transaction::new_unchecked(&self.db, TransactionBehavior::Immediate)?;
        let view = self.inventory_reader(head)?;
        let recorded = assessment_document(view.read(previous)?)?;
        let mut query: Query = recorded.field("original_query")?;
        check_receipt_budget(&query)?;
        let original: Receipt = recorded.field("original_transcript")?;
        let historical_tasks = match &original.open_tasks {
            Some(tasks) => Some(tasks.clone()),
            None => {
                // Attribute old strings only when the old content can be independently replayed.
                self.replay_receipt(Some(self.inventory_reader(head)?), previous)
                    .ok()
                    .filter(|audit| audit.matches)
                    .and_then(|audit| audit.replayed.open_tasks)
            }
        };
        for &argument in arguments {
            if !query.arguments.contains(&argument) {
                query.arguments.push(argument);
            }
        }
        query.current_at = current_at.or(query.current_at);
        let mut assessment = super::assess_in(self, &view, &query, &mut ReadInventory::default())?;
        let id = super::deposit_receipt_in(&view, &query, &mut assessment, Some(previous))?;
        let receipt = assessment.receipt;
        let deltas = historical_tasks
            .as_ref()
            .zip(receipt.open_tasks.as_ref())
            .map(|(old, new)| {
                let difference = |left: &BTreeSet<OpenTask>, right: &BTreeSet<OpenTask>| {
                    let keys: BTreeSet<_> = right.iter().map(|task| &task.key).collect();
                    left.iter()
                        .filter(|task| !keys.contains(&task.key))
                        .cloned()
                        .collect::<BTreeSet<_>>()
                };
                (difference(new, old), difference(old, new))
            });
        let (new_open_tasks, cleared_open_tasks) = deltas.unzip();
        let messages =
            |tasks: &BTreeSet<OpenTask>| tasks.iter().map(|task| task.message.clone()).collect();
        let result = Reassessment {
            previous,
            previous_head: recorded.one("snapshot")?,
            previous_standing: original.result,
            head: view.id()?,
            id,
            new_obligations: new_open_tasks.as_ref().map(messages).unwrap_or_else(|| {
                receipt
                    .obligations
                    .difference(&original.obligations)
                    .cloned()
                    .collect()
            }),
            cleared_obligations: cleared_open_tasks
                .as_ref()
                .map(messages)
                .unwrap_or_else(|| {
                    original
                        .obligations
                        .difference(&receipt.obligations)
                        .cloned()
                        .collect()
                }),
            new_open_tasks,
            cleared_open_tasks,
            receipt,
        };
        tx.commit()?;
        Ok(result)
    }
}
