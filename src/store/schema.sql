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
CREATE TABLE custody_imports(
    batch BLOB PRIMARY KEY NOT NULL,head BLOB NOT NULL
) WITHOUT ROWID;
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
CREATE TABLE search_page_edges(
    parent BLOB NOT NULL, child BLOB NOT NULL, PRIMARY KEY(parent,child)
) WITHOUT ROWID;
CREATE INDEX search_page_parents ON search_page_edges(child,parent);
CREATE TABLE search_retired(id BLOB PRIMARY KEY NOT NULL) WITHOUT ROWID;
CREATE TABLE search_builds(
    head BLOB PRIMARY KEY, state BLOB NOT NULL, checksum BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE search_build_roots(
    head BLOB NOT NULL, root BLOB NOT NULL, PRIMARY KEY(head,root)
) WITHOUT ROWID;
CREATE TABLE archive_read_views(
    scope BLOB PRIMARY KEY, token BLOB NOT NULL CHECK(length(token)=16)
) WITHOUT ROWID;
CREATE INDEX search_index_roots ON search_indexes(root);
CREATE INDEX search_build_root_owners ON search_build_roots(root,head);
CREATE TABLE search_dependencies(
    owner BLOB NOT NULL, object BLOB NOT NULL, PRIMARY KEY(owner,object)
) WITHOUT ROWID;
CREATE INDEX search_dependency_owners ON search_dependencies(object,owner);
CREATE TABLE search_owners(
    head BLOB NOT NULL, owner BLOB NOT NULL, PRIMARY KEY(head,owner)
) WITHOUT ROWID;
CREATE INDEX search_owner_heads ON search_owners(owner,head);
CREATE VIEW search_watches AS
    SELECT head,object FROM search_dependencies JOIN search_owners USING(owner);
CREATE TRIGGER search_forget AFTER DELETE ON search_owners
WHEN NOT EXISTS(SELECT 1 FROM search_owners WHERE owner=OLD.owner)
BEGIN DELETE FROM search_dependencies WHERE owner=OLD.owner; END;
CREATE VIEW search_invalidations AS SELECT head FROM search_indexes WHERE 0;
CREATE TRIGGER search_invalidate INSTEAD OF INSERT ON search_invalidations
BEGIN
    INSERT INTO archive_read_views VALUES(NEW.head,randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
    INSERT OR IGNORE INTO search_retired SELECT root FROM search_indexes WHERE head=NEW.head;
    INSERT OR IGNORE INTO search_retired SELECT root FROM search_build_roots WHERE head=NEW.head;
    DELETE FROM search_indexes WHERE head=NEW.head;
    DELETE FROM search_build_roots WHERE head=NEW.head;
    DELETE FROM search_builds WHERE head=NEW.head;
    DELETE FROM search_owners WHERE head=NEW.head;
END;
CREATE TRIGGER search_revoke AFTER UPDATE OF data,unpacked,access,point_only ON objects
WHEN (OLD.data,OLD.unpacked,OLD.access,OLD.point_only) IS NOT
     (NEW.data,NEW.unpacked,NEW.access,NEW.point_only)
BEGIN
    INSERT INTO archive_read_views VALUES(zeroblob(0),randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
    INSERT INTO search_invalidations SELECT DISTINCT head FROM search_watches WHERE object=OLD.id;
END;
CREATE TRIGGER search_remove AFTER DELETE ON objects
BEGIN
    INSERT INTO archive_read_views VALUES(zeroblob(0),randomblob(16)) ON CONFLICT(scope) DO UPDATE SET token=excluded.token;
    INSERT INTO search_invalidations SELECT DISTINCT head FROM search_watches WHERE object=OLD.id;
END;
CREATE TRIGGER search_arrival AFTER INSERT ON objects
WHEN EXISTS(SELECT 1 FROM search_dependencies WHERE object=NEW.id)
BEGIN
    INSERT INTO search_invalidations SELECT DISTINCT head FROM search_watches WHERE object=NEW.id;
END;
CREATE TRIGGER search_withhold AFTER INSERT ON archive_omissions
BEGIN INSERT INTO search_invalidations VALUES(NEW.head); END;
CREATE TRIGGER search_supply AFTER DELETE ON archive_omissions
BEGIN INSERT INTO search_invalidations VALUES(OLD.head); END;
CREATE TRIGGER search_disclose AFTER INSERT ON archive_point_access
BEGIN INSERT INTO search_invalidations VALUES(NEW.head); END;
CREATE TRIGGER search_restrict AFTER DELETE ON archive_point_access
BEGIN INSERT INTO search_invalidations VALUES(OLD.head); END;
