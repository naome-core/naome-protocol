//! Public archive fixture shared with the pre-index reader for paired measurements.
use anyhow::Result;
use naome_protocol::{
    profile::{Document, Kind, PUBLIC, link},
    store::{
        Archive,
        custody::{Item, MEMBERS, Member},
    },
    wire::Id,
};
use serde_json::json;

pub const PROFILES: usize = 128;

fn item(document: Document) -> Result<Item> {
    let access = Id::blob(PUBLIC);
    let bytes = document.encode(access)?.encode();
    Ok(Item {
        member: Member {
            id: Id::record(&bytes),
            access,
            position: None,
            absent: false,
        },
        bytes,
    })
}

pub fn append(
    db: &Archive,
    mut head: Option<Id>,
    methods: &mut Vec<Id>,
    rows: std::ops::Range<usize>,
) -> Result<Id> {
    for chunk in rows.step_by(MEMBERS) {
        let mut batch = Vec::new();
        for row in chunk..chunk + MEMBERS {
            let doc = if row < PROFILES {
                Document::new(
                    Kind::Profile,
                    &format!("method {row}"),
                    "series",
                    json!({}),
                    vec![],
                )?
            } else {
                let i = row - PROFILES;
                let label = if i.is_multiple_of(997) {
                    "red channel"
                } else {
                    "red shift in channel"
                };
                Document::new(
                    Kind::Occurrence,
                    &format!("trial {i}"),
                    "series",
                    json!({"signal":format!("{label} specimen{i:06}"),"measurements":[{"ms":i}]}),
                    vec![
                        link("uses", methods[i % 64]),
                        link("uses", methods[64 + (i / 64) % 64]),
                    ],
                )?
            };
            let entry = item(doc)?;
            if row < PROFILES {
                methods.push(entry.member.id);
            }
            batch.push(entry);
        }
        head = Some(db.custody_append("series", head, &batch)?.head);
    }
    Ok(head.unwrap())
}
