-- Every surface that gave a recipe's digest, a sorted JSON array such as ["cli","pi"].
-- Rows from before the column don't know theirs and start empty.
ALTER TABLE hashes ADD COLUMN sources TEXT NOT NULL DEFAULT '[]';
