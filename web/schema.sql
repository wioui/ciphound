-- The tables of the website, in D1. It can run again at any time: it only adds what is missing.

-- A result. Its id is the secret of its link: who has it can open the result and erase it.
CREATE TABLE IF NOT EXISTS results (
  id      TEXT PRIMARY KEY,
  host    TEXT NOT NULL,
  day     TEXT NOT NULL,    -- the day of the look: 2026-12-29, in UTC
  json    TEXT NOT NULL,    -- the report as data
  html    TEXT NOT NULL,    -- the report as one page
  created INTEGER NOT NULL  -- the time of the look, in milliseconds since 1970
);

-- For the copy of the result that a site already has today.
CREATE INDEX IF NOT EXISTS results_by_day ON results (day, host);
-- For the cleaning of what is 24 hours old.
CREATE INDEX IF NOT EXISTS results_by_time ON results (created);

-- One look for each site in a day. The day comes first: the cleaning reads it.
CREATE TABLE IF NOT EXISTS looks (
  day  TEXT NOT NULL,
  host TEXT NOT NULL,
  PRIMARY KEY (day, host)
) WITHOUT ROWID;

-- The limit for each visitor, for each network of IPv6, and for each address that is looked at. Each
-- one is a salted hash of an address: never the address itself.
CREATE TABLE IF NOT EXISTS visitors (
  day     TEXT NOT NULL,
  visitor TEXT NOT NULL,
  count   INTEGER NOT NULL,
  PRIMARY KEY (day, visitor)
) WITHOUT ROWID;
