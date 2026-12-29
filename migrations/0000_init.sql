-- ===========================================================================
-- chat-cf-v2: Milestone 1 Base Schema (0000_init.sql)
-- SQLite D1 Relational Source of Truth
-- Application-level referential integrity without foreign keys
-- ===========================================================================

-- 1. Users table
CREATE TABLE IF NOT EXISTS users (
  user_id TEXT PRIMARY KEY NOT NULL,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  salt TEXT NOT NULL,
  displayname TEXT,
  created_at INTEGER NOT NULL
);

-- 2. Rooms table
CREATE TABLE IF NOT EXISTS rooms (
  room_id TEXT PRIMARY KEY NOT NULL,
  name TEXT,
  creator TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

-- 3. Room members denormalized projection table
CREATE TABLE IF NOT EXISTS room_members (
  room_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  membership TEXT NOT NULL,
  PRIMARY KEY (room_id, user_id)
);

-- 4. Events timeline and state table
-- seq INTEGER PRIMARY KEY AUTOINCREMENT guarantees strictly monotonic sequence IDs
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  event_id TEXT UNIQUE NOT NULL,
  room_id TEXT NOT NULL,
  sender TEXT NOT NULL,
  type TEXT NOT NULL,
  state_key TEXT,
  content TEXT NOT NULL,
  origin_server_ts INTEGER NOT NULL,
  prev_seq INTEGER
);

-- 5. Room aliases directory table
CREATE TABLE IF NOT EXISTS room_aliases (
  alias TEXT PRIMARY KEY NOT NULL,
  room_id TEXT NOT NULL,
  creator TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
