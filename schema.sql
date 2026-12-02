-- Civil Protection Institute — training-request system (external version)
-- PostgreSQL schema for Neon (free tier) or Supabase Postgres.
-- Run this once in the database SQL editor before first deploy.
--
-- This file creates TABLES ONLY. There are deliberately NO seeded
-- accounts and NO default passwords anywhere in this package: the two
-- staff accounts (salem — coordinator, محمد الشحات — manager) are
-- created securely at first run, either from the INITIAL_SALEM_PASSWORD
-- / INITIAL_MANAGER_PASSWORD environment variables or from the one-time
-- setup screen the app shows while no accounts exist. Passwords are
-- stored as bcrypt hashes (the hash embeds its own salt; the
-- password_salt column is kept only for compatibility with the first
-- package version and stays empty).

CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('coordinator', 'manager')),
  display_name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sessions (
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Every staff sign-in attempt (success and failure) is logged here.
-- The login handler counts recent failures per account: 5 failures
-- lock the account for 15 minutes. Rows older than a week are pruned
-- by the login handler itself.
CREATE TABLE IF NOT EXISTS login_attempts (
  id SERIAL PRIMARY KEY,
  username TEXT NOT NULL,
  ip TEXT,
  success BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS login_attempts_lookup_idx
  ON login_attempts (username, created_at);

CREATE TABLE IF NOT EXISTS requests (
  id SERIAL PRIMARY KEY,
  trainee_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  organization TEXT NOT NULL,
  training_type TEXT NOT NULL CHECK (training_type IN ('basic', 'simulation', 'external')),
  training_category TEXT CHECK (training_category IN ('internal', 'external')),
  notes TEXT,
  receipt_name TEXT NOT NULL,
  receipt_mime TEXT NOT NULL DEFAULT '',
  -- Storage object path inside the bucket (Supabase Storage), or a local
  -- path when running with the disk fallback. Exactly one of the two
  -- file references is used per file.
  receipt_key TEXT,
  excel_name TEXT NOT NULL,
  excel_key TEXT,
  -- Direct URL fallback, used for rows imported from the Muse version's
  -- data export when the export carries an absolute file URL. (The Muse
  -- export currently emits storage-relative paths, which the importer
  -- drops — those files are re-uploaded instead.)
  receipt_url TEXT,
  excel_url TEXT,
  status TEXT NOT NULL DEFAULT 'pending_coordinator'
    CHECK (status IN ('pending_coordinator', 'pending_manager', 'scheduled',
                      'rejected_coordinator', 'rejected_manager')),
  coordinator_note TEXT,
  manager_note TEXT,
  training_date TEXT,
  training_time TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS requests_status_idx ON requests (status);
CREATE INDEX IF NOT EXISTS requests_phone_idx ON requests (phone);
