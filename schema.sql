-- Configuration only. No protocol processing lives here.
PRAGMA foreign_keys = ON;
CREATE TABLE zones (
    name BLOB PRIMARY KEY  -- canonical, uncompressed DNS wire name
) WITHOUT ROWID;
CREATE TABLE names (
    name BLOB PRIMARY KEY, -- include empty nonterminals explicitly
    zone BLOB NOT NULL REFERENCES zones(name)
) WITHOUT ROWID;
CREATE TABLE records (
    owner BLOB NOT NULL REFERENCES names(name),
    type INTEGER NOT NULL CHECK (type BETWEEN 1 AND 65534),
    ttl INTEGER NOT NULL CHECK (ttl BETWEEN 0 AND 2147483647),
    rdata BLOB NOT NULL CHECK (length(rdata) <= 65535),
    PRIMARY KEY (owner, type, rdata)
) WITHOUT ROWID;
