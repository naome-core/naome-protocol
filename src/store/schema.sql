CREATE TABLE objects(
    serial INTEGER PRIMARY KEY, id BLOB NOT NULL UNIQUE, access BLOB NOT NULL,
    point_only INTEGER NOT NULL DEFAULT 0 CHECK(point_only IN (0,1)), unpacked INTEGER, data BLOB
);
CREATE TABLE heads(id BLOB PRIMARY KEY NOT NULL, manifest BLOB NOT NULL,local INTEGER NOT NULL);
CREATE TABLE archive_groups(id BLOB PRIMARY KEY NOT NULL,manifest BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE custody_pages(id BLOB PRIMARY KEY NOT NULL, data BLOB NOT NULL CHECK(typeof(data)='blob' AND length(data)>0));
CREATE TABLE custody_heads(id BLOB PRIMARY KEY NOT NULL, data BLOB NOT NULL,rebuilt INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE custody_jumps(head BLOB,level INTEGER,ancestor BLOB NOT NULL,PRIMARY KEY(head,level)) WITHOUT ROWID;
CREATE TABLE custody_receipts(id BLOB PRIMARY KEY NOT NULL,data BLOB NOT NULL) WITHOUT ROWID;
CREATE TABLE custody_tips(source TEXT,head BLOB,PRIMARY KEY(source,head)) WITHOUT ROWID;
CREATE TABLE archive_seals(
    id BLOB PRIMARY KEY NOT NULL,source TEXT NOT NULL,parents BLOB NOT NULL,
    high_water INTEGER NOT NULL,withdrawal_serial INTEGER NOT NULL
);
CREATE INDEX archive_seals_lookup ON archive_seals(source,parents,high_water,withdrawal_serial);
CREATE TABLE archive_seal_parents(source TEXT NOT NULL,parent BLOB NOT NULL,PRIMARY KEY(source,parent)) WITHOUT ROWID;
CREATE TABLE custody_withdrawal_log(serial INTEGER PRIMARY KEY,object BLOB UNIQUE NOT NULL);
CREATE TRIGGER custody_log_withdrawal AFTER UPDATE OF data ON objects
WHEN OLD.data IS NOT NULL AND NEW.data IS NULL
BEGIN INSERT OR IGNORE INTO custody_withdrawal_log(object) VALUES(NEW.id); END;
CREATE TRIGGER custody_log_absence AFTER INSERT ON objects WHEN NEW.data IS NULL
BEGIN INSERT OR IGNORE INTO custody_withdrawal_log(object) VALUES(NEW.id); END;
CREATE TABLE archive_point_access(head BLOB NOT NULL,member BLOB NOT NULL,access BLOB NOT NULL,issued INTEGER NOT NULL,PRIMARY KEY(head,member)) WITHOUT ROWID;
CREATE TABLE archive_omissions(head BLOB NOT NULL,member BLOB NOT NULL,PRIMARY KEY(head,member)) WITHOUT ROWID;
CREATE TABLE search_pages(id BLOB PRIMARY KEY NOT NULL, data BLOB NOT NULL CHECK(typeof(data)='blob' AND length(data)>0));
CREATE TABLE search_indexes(
    head BLOB PRIMARY KEY, root BLOB NOT NULL, records INTEGER NOT NULL,
    limited INTEGER NOT NULL, checksum BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE archive_read_views(
    scope BLOB PRIMARY KEY, token BLOB NOT NULL CHECK(length(token)=16)
) WITHOUT ROWID;
CREATE TRIGGER search_revoke AFTER UPDATE OF data,unpacked,access,point_only ON objects
BEGIN
    INSERT INTO archive_read_views VALUES(zeroblob(0),randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
    DELETE FROM search_indexes;
    DELETE FROM search_pages;
END;
CREATE TRIGGER search_remove AFTER DELETE ON objects
BEGIN
    INSERT INTO archive_read_views VALUES(zeroblob(0),randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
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
