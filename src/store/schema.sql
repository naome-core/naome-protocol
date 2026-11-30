CREATE TABLE IF NOT EXISTS objects(id TEXT PRIMARY KEY, data BLOB, access TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS heads(id TEXT PRIMARY KEY, manifest BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS rep_imported_heads(head TEXT PRIMARY KEY REFERENCES heads(id));
CREATE TABLE IF NOT EXISTS rep_search_selection(singleton INTEGER PRIMARY KEY CHECK(singleton=1), head TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS releases(head TEXT PRIMARY KEY REFERENCES heads(id));
CREATE TABLE IF NOT EXISTS suspended_releases(head TEXT PRIMARY KEY REFERENCES releases(head));
CREATE VIEW IF NOT EXISTS available_releases AS SELECT head FROM releases EXCEPT SELECT head FROM suspended_releases;
CREATE TABLE reservation_ledger(singleton INTEGER PRIMARY KEY CHECK(singleton=1), id TEXT NOT NULL CHECK(length(id)=64 AND id NOT GLOB '*[^0-9a-f]*'));
INSERT INTO reservation_ledger VALUES(1,lower(hex(randomblob(32))));
CREATE TABLE IF NOT EXISTS limits(resource TEXT PRIMARY KEY, capacity INTEGER NOT NULL CHECK(capacity>=0));
CREATE TABLE IF NOT EXISTS revocations(authority TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS attempts(id TEXT PRIMARY KEY, request BLOB NOT NULL, state TEXT NOT NULL, witness TEXT);

CREATE TABLE IF NOT EXISTS custody_pages(id TEXT PRIMARY KEY NOT NULL, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS custody_heads(id TEXT PRIMARY KEY, data BLOB NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS custody_restricted_heads ON custody_heads(id)
WHERE json_extract(CAST(data AS TEXT),'$.restricted')=1;
CREATE TABLE IF NOT EXISTS custody_jumps(head TEXT,level INTEGER,ancestor TEXT NOT NULL,PRIMARY KEY(head,level)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS custody_packs(id INTEGER PRIMARY KEY,data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS custody_records(id TEXT PRIMARY KEY,pack INTEGER NOT NULL,start INTEGER NOT NULL,length INTEGER NOT NULL,access TEXT NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS custody_withdrawals ON objects(id) WHERE data IS NULL;
CREATE TABLE IF NOT EXISTS custody_shared(head TEXT PRIMARY KEY REFERENCES custody_heads(id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS custody_receipts(id TEXT PRIMARY KEY,data BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS custody_tips(source TEXT,head TEXT,PRIMARY KEY(source,head)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS archive_extents(
    id TEXT PRIMARY KEY,length INTEGER NOT NULL,inline_data BLOB
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS archive_extent_blocks(id TEXT,ordinal INTEGER,data BLOB NOT NULL,PRIMARY KEY(id,ordinal)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS archive_epoch(singleton INTEGER PRIMARY KEY CHECK(singleton=1), withdrawn INTEGER NOT NULL);
INSERT OR IGNORE INTO archive_epoch VALUES(1,0);
CREATE TRIGGER IF NOT EXISTS archive_withdrawal_epoch AFTER UPDATE OF data ON objects
WHEN OLD.data IS NOT NULL AND NEW.data IS NULL
BEGIN UPDATE archive_epoch SET withdrawn=withdrawn+1 WHERE singleton=1; END;
CREATE TABLE IF NOT EXISTS archive_seals(
    id TEXT PRIMARY KEY,source TEXT NOT NULL,parents TEXT NOT NULL,
    high_water INTEGER NOT NULL,epoch INTEGER NOT NULL,withdrawal_serial INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS archive_seals_lookup ON archive_seals(source,parents,high_water,epoch);
CREATE TABLE IF NOT EXISTS archive_deposits(serial INTEGER PRIMARY KEY,id TEXT NOT NULL UNIQUE);
CREATE TABLE archive_point_only(id TEXT PRIMARY KEY NOT NULL) WITHOUT ROWID;
CREATE TABLE archive_seal_parents(source TEXT NOT NULL,parent TEXT NOT NULL,PRIMARY KEY(source,parent)) WITHOUT ROWID;
CREATE TRIGGER archive_seal_index_parents AFTER INSERT ON archive_seals
BEGIN INSERT OR IGNORE INTO archive_seal_parents SELECT NEW.source,value FROM json_each(NEW.parents); END;
CREATE TRIGGER IF NOT EXISTS archive_catalog_append AFTER INSERT ON objects
WHEN NOT EXISTS(SELECT 1 FROM archive_point_only WHERE id=NEW.id)
BEGIN INSERT OR IGNORE INTO archive_deposits(id) VALUES(NEW.id); END;
CREATE TABLE IF NOT EXISTS archive_release_members(member TEXT NOT NULL,head TEXT NOT NULL REFERENCES releases(head),PRIMARY KEY(member,head)) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS custody_pull_cursors(target TEXT PRIMARY KEY,cursor TEXT NOT NULL,sequence INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS custody_withdrawal_log(serial INTEGER PRIMARY KEY,object TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS custody_grant_checks(head TEXT PRIMARY KEY,serial INTEGER NOT NULL) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS custody_log_withdrawal AFTER UPDATE OF data ON objects
WHEN OLD.data IS NOT NULL AND NEW.data IS NULL
BEGIN INSERT OR IGNORE INTO custody_withdrawal_log(object) VALUES(NEW.id); END;
CREATE TRIGGER IF NOT EXISTS custody_log_absence AFTER INSERT ON objects WHEN NEW.data IS NULL
BEGIN INSERT OR IGNORE INTO custody_withdrawal_log(object) VALUES(NEW.id); END;
CREATE TABLE IF NOT EXISTS archive_point_access(head TEXT NOT NULL,member TEXT NOT NULL,access TEXT NOT NULL,PRIMARY KEY(head,member)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS archive_exchange_sessions(
    head TEXT NOT NULL, cursor TEXT, seen INTEGER NOT NULL,
    complete INTEGER NOT NULL, descriptor BLOB NOT NULL,
    supplied INTEGER NOT NULL CHECK(supplied BETWEEN 0 AND seen), PRIMARY KEY(head)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS archive_exchange_staged(
    head TEXT NOT NULL, id TEXT NOT NULL, access TEXT NOT NULL,
    PRIMARY KEY(head,id)
) WITHOUT ROWID;
CREATE INDEX archive_exchange_staged_object ON archive_exchange_staged(id,head);
CREATE TABLE archive_exchange_staging_limit(bytes INTEGER NOT NULL);
INSERT INTO archive_exchange_staging_limit VALUES(256 * 1024 * 1024);
CREATE TABLE archive_exchange_usage(head TEXT PRIMARY KEY,bytes INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE archive_exchange_staged_pages(
    head TEXT,id TEXT,data BLOB NOT NULL,PRIMARY KEY(head,id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS archive_exchange_backlinks(
    head TEXT NOT NULL,target TEXT NOT NULL,record TEXT NOT NULL,PRIMARY KEY(head,target,record)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS archive_exchange_backlink_state(
    head TEXT PRIMARY KEY,seen INTEGER NOT NULL,covered INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE rep_attempt_spend(
    authority TEXT NOT NULL,
    resource TEXT NOT NULL,
    spent INTEGER NOT NULL CHECK(typeof(spent)='integer' AND spent>=0),
    PRIMARY KEY(authority,resource)
) WITHOUT ROWID;
CREATE TRIGGER rep_attempt_spend_insert AFTER INSERT ON attempts BEGIN
    INSERT INTO rep_attempt_spend
        SELECT json_extract(CAST(NEW.request AS TEXT),'$.authority'),cost.key,cost.value
        FROM json_each(CAST(NEW.request AS TEXT),'$.costs') AS cost WHERE true
        ON CONFLICT(authority,resource) DO UPDATE SET spent=spent+excluded.spent;
END;
