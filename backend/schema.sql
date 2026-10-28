-- ChoreGuard local database (SQLite)
-- Every chore and membership points to a household. Phase 3 uses this link
-- to make sure users can only see their own household's data.

CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    email       TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS households (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL,
    type        TEXT NOT NULL CHECK (type IN ('house', 'apartment')),
    created_by  INTEGER NOT NULL REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS memberships (
    user_id       INTEGER NOT NULL REFERENCES users(id),
    household_id  INTEGER NOT NULL REFERENCES households(id),
    role          TEXT NOT NULL CHECK (role IN ('owner', 'member')),
    PRIMARY KEY (user_id, household_id)
);

CREATE TABLE IF NOT EXISTS chores (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    household_id  INTEGER NOT NULL REFERENCES households(id),
    assigned_to   INTEGER REFERENCES users(id),
    title         TEXT NOT NULL,
    instructions  TEXT,
    due_date      TEXT NOT NULL,          -- YYYY-MM-DD
    status        TEXT NOT NULL DEFAULT 'todo' CHECK (status IN ('todo', 'done'))
);
