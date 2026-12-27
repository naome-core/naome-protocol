//! Inactive, transaction-local replay horizons have a fixed encoded-byte budget.
use super::{ReadInventory, Snapshot};
use crate::wire::Id;
use anyhow::Result;
use std::collections::VecDeque;

const LIMIT: usize = 8 * 1024 * 1024;
// Retain the checked inventory and all enclosing access scopes together.
fn cost(cut: &Snapshot) -> usize {
    (cut.objects.len() + cut.parents.len() + cut.inherited_access.len())
        .saturating_mul(128)
        .saturating_add(1024)
}
#[derive(Default)]
pub(super) struct Cache(VecDeque<(Id, Snapshot, Box<[u8]>)>);
impl Cache {
    pub(super) fn remember(
        &mut self,
        id: Id,
        cut: &Snapshot,
        inventory: &ReadInventory,
    ) -> Result<()> {
        let size = cost(cut);
        if size > LIMIT {
            return Ok(());
        }
        let mut buf = crate::wire::LimitedBuffer {
            bytes: Vec::new(),
            limit: LIMIT - size,
            message: "replay cache capacity",
        };
        if serde_json::to_writer(&mut buf, inventory).is_err() {
            return Ok(());
        }
        let mut total = self
            .0
            .iter()
            .map(|(_, c, v)| cost(c) + v.len())
            .sum::<usize>()
            + size
            + buf.bytes.len();
        while total > LIMIT || self.0.len() >= 8 {
            let (_, c, v) = self.0.pop_front().expect("nonempty replay cache");
            total -= cost(&c) + v.len();
        }
        self.0
            .push_back((id, cut.clone(), buf.bytes.into_boxed_slice()));
        Ok(())
    }
    pub(super) fn take(&mut self, id: Id) -> Result<Option<(Snapshot, ReadInventory)>> {
        let Some(n) = self.0.iter().position(|(key, ..)| *key == id) else {
            return Ok(None);
        };
        let (_, cut, bytes) = self.0.remove(n).expect("located horizon");
        let inventory = serde_json::from_slice(&bytes)?;
        cut.manifest().verify(id)?;
        Ok(Some((cut, inventory)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        profile::{PUBLIC, READ_ONLY},
        store::Archive,
    };

    #[test]
    fn restoring_a_historical_cut_preserves_its_selected_access_context() -> Result<()> {
        let source = Archive::memory()?;
        let evidence = b"historical observation held under a different local grant";
        let id = source.blob(evidence, Id::blob(READ_ONLY))?.id;
        let historical = source.snapshot("historical cut", Default::default())?;
        let historical_id = source.deposit_manifest(&historical)?;
        let published = source.snapshot_id("published cut", [historical_id].into())?;
        source.withdraw(id)?;

        let recipient = Archive::memory()?;
        recipient.blob(evidence, Id::blob(PUBLIC))?;
        recipient.merge_head(&source, published)?;
        let selected = recipient.head(published)?;
        let historical = recipient.linked_snapshot(&selected, historical_id)?;
        assert!(recipient.resolve(&historical, id, "read").is_err());

        let mut cache = Cache::default();
        cache.remember(historical_id, &historical, &ReadInventory::for_replay())?;
        let (restored, _) = cache.take(historical_id)?.expect("retained historical cut");
        assert_eq!(restored.id()?, historical_id);
        assert!(recipient.resolve(&restored, id, "read").is_err());
        assert!(recipient.resolve(&restored, id, "train").is_err());
        Ok(())
    }
}
