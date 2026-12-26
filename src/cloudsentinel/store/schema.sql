-- CloudSentinel, database version 1. Ordinary tables: WITHOUT ROWID doubled the size in our test.
-- Raw AWS replies are the only truth. Everything under "results" can be thrown away and worked out again.

CREATE TABLE account (
  id         TEXT PRIMARY KEY,                 -- aws:111122223333   (aws-cn:..., aws-us-gov:...)
  tenant     TEXT NOT NULL DEFAULT 'local',    -- for a hosted version later
  number     TEXT NOT NULL,
  name       TEXT,
  first_seen TEXT NOT NULL
) STRICT;

CREATE TABLE scan (
  id                TEXT PRIMARY KEY,          -- 20261224T101500Z-7f3a
  account_id        TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  service           TEXT NOT NULL,             -- what the person chose: ec2, later s3 and iam
  region            TEXT NOT NULL,
  status            TEXT NOT NULL CHECK (status IN ('running', 'done', 'partial', 'stopped', 'failed', 'interrupted')),
  started_at        TEXT NOT NULL,
  ended_at          TEXT,
  rounds            INTEGER NOT NULL DEFAULT 0,
  hit_limit         INTEGER NOT NULL DEFAULT 0 CHECK (hit_limit IN (0, 1)),
  caller_arn        TEXT NOT NULL,
  app_version       TEXT NOT NULL,
  botocore_version  TEXT NOT NULL,
  redactor_version  INTEGER NOT NULL,
  error             TEXT
) STRICT;

CREATE TABLE reply (                           -- one AWS call and what came back, refusals included
  id           INTEGER PRIMARY KEY,
  account_id   TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  scan_id      TEXT NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
  region       TEXT NOT NULL,                  -- 'global' for IAM, Organizations and the bucket list
  service      TEXT NOT NULL,
  operation    TEXT NOT NULL,
  params       TEXT NOT NULL,                  -- JSON with sorted keys, without page tokens
  status       TEXT NOT NULL CHECK (status IN ('ok', 'none', 'partial', 'denied', 'throttled', 'timeout', 'region_off', 'unsupported', 'failed')),
  error_code   TEXT,
  error_text   TEXT,
  read_at      TEXT NOT NULL,
  took_ms      INTEGER NOT NULL DEFAULT 0,
  pages        INTEGER NOT NULL DEFAULT 1,
  row_count    INTEGER,
  content_hash TEXT,                           -- raw/<first two letters>/<hash>.json.gz, written once
  CHECK ((status IN ('ok', 'partial')) = (content_hash IS NOT NULL)),
  UNIQUE (scan_id, region, service, operation, params, read_at)
) STRICT;
CREATE INDEX reply_newest ON reply (account_id, region, service, operation, params, read_at);

-- ------------------------------------------------------------------ results: can always be worked out again
CREATE TABLE analysis (
  id             TEXT PRIMARY KEY,
  account_id     TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  scan_id        TEXT NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
  created_at     TEXT NOT NULL,
  as_of          TEXT NOT NULL,                -- the "now" used for ages
  rules_hash     TEXT NOT NULL,                -- all knowledge files together
  engine_version TEXT NOT NULL,
  settings_hash  TEXT NOT NULL,
  replies_hash   TEXT NOT NULL,                -- which replies went in
  result_hash    TEXT NOT NULL                 -- results/<hash>.json.gz
) STRICT;

CREATE TABLE analysis_reply (
  analysis_id TEXT NOT NULL REFERENCES analysis(id) ON DELETE CASCADE,
  reply_id    INTEGER NOT NULL REFERENCES reply(id),
  UNIQUE (analysis_id, reply_id)
) STRICT;

CREATE TABLE path (
  analysis_id TEXT NOT NULL REFERENCES analysis(id) ON DELETE CASCADE,
  variant_key TEXT NOT NULL,                   -- exactly these steps and things
  path_key    TEXT NOT NULL,                   -- the same way, whatever its evidence
  pair_key    TEXT NOT NULL,                   -- the same start and target
  status      TEXT NOT NULL CHECK (status IN ('confirmed', 'possible')),
  severity    TEXT NOT NULL,
  start       TEXT NOT NULL,
  target      TEXT NOT NULL,
  change      TEXT NOT NULL,                   -- new, same, changed, came_back, newly_visible, rule_change
  body        TEXT NOT NULL,                   -- the whole path record as JSON
  UNIQUE (analysis_id, variant_key)
) STRICT;

CREATE TABLE finding (
  analysis_id TEXT NOT NULL REFERENCES analysis(id) ON DELETE CASCADE,
  key         TEXT NOT NULL,
  kind        TEXT NOT NULL,
  resource    TEXT NOT NULL,
  severity    TEXT NOT NULL,
  change      TEXT NOT NULL,
  body        TEXT NOT NULL,
  UNIQUE (analysis_id, key)
) STRICT;

-- ------------------------------------------------------------------ what the person told us
CREATE TABLE mark (                            -- never deleted by a scan
  account_id TEXT NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  subject    TEXT NOT NULL,                    -- an ARN or a path_key
  kind       TEXT NOT NULL,                    -- important, not_important, accepted, i_fixed_it, website, audit_log
  value      TEXT NOT NULL DEFAULT '',
  note       TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE (account_id, subject, kind)
) STRICT;

CREATE TABLE setting (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;

CREATE TABLE explanation (                     -- AI text. Safe to delete
  facts_hash     TEXT NOT NULL,
  model          TEXT NOT NULL,
  prompt_version TEXT NOT NULL,             -- fingerprint of the prompt and the shape of the answer
  body           TEXT NOT NULL,
  created_at     TEXT NOT NULL,
  UNIQUE (facts_hash, model, prompt_version)
) STRICT;
