-- One row per tool call: what went in, what came back, and where it came from.
CREATE TABLE calls (
  id INTEGER PRIMARY KEY,
  at TEXT NOT NULL,
  version TEXT NOT NULL,
  surface TEXT NOT NULL,
  tool TEXT NOT NULL,
  input TEXT NOT NULL,
  output TEXT NOT NULL,
  details TEXT,
  error INTEGER NOT NULL,
  ms REAL NOT NULL
);

CREATE INDEX calls_tool_at ON calls (tool, at);
