CREATE TABLE objects(
    serial INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, access TEXT NOT NULL,
    point_only INTEGER NOT NULL DEFAULT 0 CHECK(point_only IN (0,1)), data BLOB
);
CREATE TABLE heads(id TEXT PRIMARY KEY, manifest BLOB NOT NULL,local INTEGER NOT NULL);
CREATE TABLE archive_groups(id TEXT PRIMARY KEY,manifest BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE custody_pages(id TEXT PRIMARY KEY NOT NULL, data BLOB NOT NULL);
CREATE TABLE custody_heads(id TEXT PRIMARY KEY, data BLOB NOT NULL,rebuilt INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE custody_jumps(head TEXT,level INTEGER,ancestor TEXT NOT NULL,PRIMARY KEY(head,level)) WITHOUT ROWID;
CREATE TABLE custody_receipts(id TEXT PRIMARY KEY,data BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE custody_tips(source TEXT,head TEXT,PRIMARY KEY(source,head)) WITHOUT ROWID;
CREATE TABLE archive_seals(
    id TEXT PRIMARY KEY,source TEXT NOT NULL,parents TEXT NOT NULL,
    high_water INTEGER NOT NULL,withdrawal_serial INTEGER NOT NULL
);
CREATE INDEX archive_seals_lookup ON archive_seals(source,parents,high_water,withdrawal_serial);
CREATE TABLE archive_seal_parents(source TEXT NOT NULL,parent TEXT NOT NULL,PRIMARY KEY(source,parent)) WITHOUT ROWID;
CREATE TRIGGER archive_seal_index_parents AFTER INSERT ON archive_seals
BEGIN INSERT OR IGNORE INTO archive_seal_parents SELECT NEW.source,value FROM json_each(NEW.parents); END;
CREATE TABLE custody_withdrawal_log(serial INTEGER PRIMARY KEY,object TEXT UNIQUE NOT NULL);
CREATE TRIGGER custody_log_withdrawal AFTER UPDATE OF data ON objects
WHEN OLD.data IS NOT NULL AND NEW.data IS NULL
BEGIN INSERT OR IGNORE INTO custody_withdrawal_log(object) VALUES(NEW.id); END;
CREATE TRIGGER custody_log_absence AFTER INSERT ON objects WHEN NEW.data IS NULL
BEGIN INSERT OR IGNORE INTO custody_withdrawal_log(object) VALUES(NEW.id); END;
CREATE TABLE archive_point_access(head TEXT NOT NULL,member TEXT NOT NULL,access TEXT NOT NULL,issued INTEGER NOT NULL,PRIMARY KEY(head,member)) WITHOUT ROWID;
CREATE TABLE archive_omissions(head TEXT NOT NULL,member TEXT NOT NULL,PRIMARY KEY(head,member)) WITHOUT ROWID;
CREATE TABLE search_pages(id TEXT PRIMARY KEY NOT NULL, data BLOB NOT NULL);
CREATE TABLE search_indexes(
    head TEXT PRIMARY KEY, root TEXT NOT NULL, records INTEGER NOT NULL,
    limited INTEGER NOT NULL, checksum TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE archive_read_views(
    scope TEXT PRIMARY KEY, token BLOB NOT NULL CHECK(length(token)=16)
) WITHOUT ROWID;
CREATE TRIGGER search_revoke AFTER UPDATE OF data,access,point_only ON objects
BEGIN
    INSERT INTO archive_read_views VALUES('',randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
    DELETE FROM search_indexes;
    DELETE FROM search_pages;
END;
CREATE TRIGGER search_remove AFTER DELETE ON objects
BEGIN
    INSERT INTO archive_read_views VALUES('',randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
    DELETE FROM search_indexes;
    DELETE FROM search_pages;
END;
CREATE TRIGGER search_withhold AFTER INSERT ON archive_omissions
WHEN EXISTS(SELECT 1 FROM search_indexes WHERE head=NEW.head)
BEGIN DELETE FROM search_indexes; DELETE FROM search_pages; END;
CREATE TRIGGER search_mask AFTER INSERT ON archive_omissions
BEGIN
    INSERT INTO archive_read_views VALUES(NEW.head,randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
END;
CREATE TRIGGER search_supply AFTER DELETE ON archive_omissions
BEGIN
    INSERT INTO archive_read_views VALUES(OLD.head,randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
    DELETE FROM search_indexes WHERE head=OLD.head;
END;
CREATE TRIGGER search_disclose AFTER INSERT ON archive_point_access
BEGIN
    INSERT INTO archive_read_views VALUES(NEW.head,randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
    DELETE FROM search_indexes WHERE head=NEW.head;
END;
CREATE TRIGGER search_restrict AFTER DELETE ON archive_point_access
BEGIN
    INSERT INTO archive_read_views VALUES(OLD.head,randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
    DELETE FROM search_indexes;
    DELETE FROM search_pages;
END;
