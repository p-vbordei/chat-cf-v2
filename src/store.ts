// ===========================================================================
// chat-cf-v2: Storage & Query Abstraction Layer (src/store.ts)
// D1 SQLite operations, KV caching (auth, email, profile, account data)
// Atomic batching and application-level referential integrity
// ===========================================================================

import type {
  Env,
  HierarchyResponse,
  HierarchyRoom,
  InsertEventInput,
  PowerLevelsContent,
  PublicRoomRow,
  PublicRoomsChunk,
  PublicRoomsResponse,
  RoomAliasRow,
  RoomMember,
  RoomRow,
  SeqEvent,
  SessionInfo,
  SyncedEvent,
  UserRow,
  UserSyncDO,
} from "./types";
import {
  buildDeviceId,
  buildEventId,
  buildRoomId,
  buildToken,
  buildUser,
  hashPassword,
} from "./ids";

export const SESSION_TTL = 1_209_600; // 14 days in seconds

interface EventRow {
  seq?: number;
  event_id: string;
  type: string;
  sender: string;
  content: string;
  state_key: string | null;
  origin_server_ts: number;
}

export function toSyncedEvent(row: EventRow): SyncedEvent {
  let parsedContent: Record<string, unknown> = {};
  try {
    parsedContent = JSON.parse(row.content) as Record<string, unknown>;
  } catch {
    parsedContent = {};
  }
  const ev: SyncedEvent = {
    event_id: row.event_id,
    type: row.type,
    sender: row.sender,
    content: parsedContent,
    origin_server_ts: Number(row.origin_server_ts),
  };
  if (row.state_key !== null && row.state_key !== undefined) {
    ev.state_key = row.state_key;
  }
  return ev;
}

// ---------------------------------------------------------------------------
// 1. User & Account Management
// ---------------------------------------------------------------------------

export async function createUser(
  env: Env,
  username: string,
  password: string,
  displayname?: string | null,
  serverName?: string
): Promise<UserRow> {
  const normUser = username.toLowerCase().trim();
  if (normUser.length > 255) {
    throw new Error("Username exceeds maximum length of 255 characters");
  }
  const server = serverName || env.SERVER_NAME || "localhost:8788";
  const userId = buildUser(normUser, server);
  const { hash, salt } = await hashPassword(password);
  const now = Date.now();
  const dname = displayname ?? null;

  await env.DB.prepare(
    "INSERT INTO users (user_id, username, password_hash, salt, displayname, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(userId, normUser, hash, salt, dname, now).run();

  return {
    user_id: userId,
    username: normUser,
    password_hash: hash,
    salt,
    displayname: dname,
    created_at: now,
  };
}

export async function findUserByUsername(
  env: Env,
  username: string
): Promise<UserRow | null> {
  const norm = username.toLowerCase().trim();
  return env.DB.prepare(
    "SELECT user_id, username, password_hash, salt, displayname, created_at FROM users WHERE username = ?"
  ).bind(norm).first<UserRow>();
}

export async function findUserByUserId(
  env: Env,
  userId: string
): Promise<UserRow | null> {
  return env.DB.prepare(
    "SELECT user_id, username, password_hash, salt, displayname, created_at FROM users WHERE user_id = ?"
  ).bind(userId).first<UserRow>();
}

export async function findUserByIdentifier(
  env: Env,
  identifier: string
): Promise<UserRow | null> {
  const trimmed = identifier.trim();
  if (trimmed.startsWith("@")) {
    return findUserByUserId(env, trimmed);
  }
  if (trimmed.includes("@")) {
    return findUserByEmail(env, trimmed);
  }
  return findUserByUsername(env, trimmed);
}

export async function updateUserPassword(
  env: Env,
  userId: string,
  newPassword: string
): Promise<void> {
  const { hash, salt } = await hashPassword(newPassword);
  await env.DB.prepare(
    "UPDATE users SET password_hash = ?, salt = ? WHERE user_id = ?"
  ).bind(hash, salt, userId).run();
}

// ---------------------------------------------------------------------------
// 2. Email Linking (Workers KV)
// ---------------------------------------------------------------------------

export async function setUserEmail(
  env: Env,
  email: string,
  userId: string
): Promise<boolean> {
  const norm = email.trim().toLowerCase();
  const existing = await env.KV.get(`email:${norm}`);
  if (existing && existing !== userId) {
    return false;
  }
  await env.KV.put(`email:${norm}`, userId);

  const raw = await env.KV.get(`user_emails:${userId}`);
  const list: string[] = raw ? JSON.parse(raw) : [];
  if (!list.includes(norm)) {
    list.push(norm);
    await env.KV.put(`user_emails:${userId}`, JSON.stringify(list));
  }
  return true;
}

export async function getUserEmails(
  env: Env,
  userId: string
): Promise<string[]> {
  const raw = await env.KV.get(`user_emails:${userId}`);
  return raw ? JSON.parse(raw) : [];
}

export async function findUserByEmail(
  env: Env,
  email: string
): Promise<UserRow | null> {
  const norm = email.trim().toLowerCase();
  const userId = await env.KV.get(`email:${norm}`);
  if (userId) return findUserByUserId(env, userId);
  return null;
}

// ---------------------------------------------------------------------------
// 3. Session Management (Workers KV <5ms Caching)
// ---------------------------------------------------------------------------

export async function createSession(
  env: Env,
  userId: string,
  deviceId?: string
): Promise<{ token: string; deviceId: string }> {
  const token = buildToken("syt_");
  const assignedDeviceId = deviceId || buildDeviceId();
  const sessionData: SessionInfo = { userId, deviceId: assignedDeviceId };

  // Primary sub-5ms KV token cache
  await env.KV.put(`auth:${token}`, JSON.stringify(sessionData), {
    expirationTtl: SESSION_TTL,
  });

  // Backward-compatible sess:<token> pointer
  await env.KV.put(`sess:${token}`, userId, {
    expirationTtl: SESSION_TTL,
  });

  // Track user active session tokens for logout/all
  const rawTokens = await env.KV.get(`user_tokens:${userId}`);
  const tokens: string[] = rawTokens ? JSON.parse(rawTokens) : [];
  tokens.push(token);
  await env.KV.put(`user_tokens:${userId}`, JSON.stringify(tokens), {
    expirationTtl: SESSION_TTL,
  });

  return { token, deviceId: assignedDeviceId };
}

export async function resolveSession(
  env: Env,
  token: string
): Promise<SessionInfo | null> {
  // 1. Primary KV cache lookup
  const cached = await env.KV.get(`auth:${token}`);
  if (cached) {
    try {
      return JSON.parse(cached) as SessionInfo;
    } catch {
      return { userId: cached, deviceId: "default" };
    }
  }

  // 2. Backward compatibility fallback (sess:<token>)
  const legacy = await env.KV.get(`sess:${token}`);
  if (legacy) {
    const session: SessionInfo = { userId: legacy, deviceId: "default" };
    await env.KV.put(`auth:${token}`, JSON.stringify(session), {
      expirationTtl: SESSION_TTL,
    });
    return session;
  }

  return null;
}

export async function deleteSession(env: Env, token: string): Promise<void> {
  const session = await resolveSession(env, token);
  await env.KV.delete(`auth:${token}`);
  await env.KV.delete(`sess:${token}`);

  if (session) {
    const rawTokens = await env.KV.get(`user_tokens:${session.userId}`);
    if (rawTokens) {
      const tokens: string[] = JSON.parse(rawTokens);
      const remaining = tokens.filter((t) => t !== token);
      await env.KV.put(`user_tokens:${session.userId}`, JSON.stringify(remaining), {
        expirationTtl: SESSION_TTL,
      });
    }
  }
}

export async function deleteAllUserSessions(
  env: Env,
  userId: string
): Promise<void> {
  const rawTokens = await env.KV.get(`user_tokens:${userId}`);
  if (rawTokens) {
    const tokens: string[] = JSON.parse(rawTokens);
    for (const t of tokens) {
      await env.KV.delete(`auth:${t}`);
      await env.KV.delete(`sess:${t}`);
    }
    await env.KV.delete(`user_tokens:${userId}`);
  }
}

// ---------------------------------------------------------------------------
// 4. Room & Membership Operations
// ---------------------------------------------------------------------------

export async function createRoom(
  env: Env,
  creator: string,
  name: string | null,
  roomId?: string
): Promise<string> {
  const room_id = roomId || buildRoomId(env.SERVER_NAME);
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO rooms (room_id, name, creator, created_at) VALUES (?, ?, ?, ?)"
  ).bind(room_id, name ?? null, creator, now).run();
  return room_id;
}

export async function getRoom(
  env: Env,
  roomId: string
): Promise<RoomRow | null> {
  return env.DB.prepare(
    "SELECT room_id, name, creator, created_at FROM rooms WHERE room_id = ?"
  ).bind(roomId).first<RoomRow>();
}

export async function updateMembership(
  env: Env,
  roomId: string,
  userId: string,
  membership: string
): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO room_members (room_id, user_id, membership) VALUES (?, ?, ?) " +
    "ON CONFLICT (room_id, user_id) DO UPDATE SET membership = excluded.membership"
  ).bind(roomId, userId, membership).run();
}

export async function addMember(
  env: Env,
  roomId: string,
  userId: string
): Promise<void> {
  await updateMembership(env, roomId, userId, "join");
}

export async function removeMember(
  env: Env,
  roomId: string,
  userId: string
): Promise<void> {
  await updateMembership(env, roomId, userId, "leave");
}

export async function getMember(
  env: Env,
  roomId: string,
  userId: string
): Promise<RoomMember | null> {
  return env.DB.prepare(
    "SELECT rm.user_id, rm.membership, u.displayname FROM room_members rm " +
    "LEFT JOIN users u ON u.user_id = rm.user_id WHERE rm.room_id = ? AND rm.user_id = ?"
  ).bind(roomId, userId).first<RoomMember>();
}

export async function isMember(
  env: Env,
  roomId: string,
  userId: string
): Promise<boolean> {
  const row = await env.DB.prepare(
    "SELECT 1 AS x FROM room_members WHERE room_id = ? AND user_id = ? AND membership = 'join'"
  ).bind(roomId, userId).first<{ x: number }>();
  return row !== null;
}

export async function getMembers(
  env: Env,
  roomId: string
): Promise<RoomMember[]> {
  const rows = await env.DB.prepare(
    "SELECT rm.user_id, rm.membership, u.displayname FROM room_members rm " +
    "LEFT JOIN users u ON u.user_id = rm.user_id WHERE rm.room_id = ?"
  ).bind(roomId).all<RoomMember>();
  return rows.results.map((r) => ({
    user_id: r.user_id,
    membership: r.membership,
    displayname: r.displayname ?? null,
  }));
}

export async function getJoinedMembers(
  env: Env,
  roomId: string
): Promise<string[]> {
  const rows = await env.DB.prepare(
    "SELECT user_id FROM room_members WHERE room_id = ? AND membership = 'join'"
  ).bind(roomId).all<{ user_id: string }>();
  return rows.results.map((r) => r.user_id);
}

export async function getJoinedRoomIds(
  env: Env,
  userId: string
): Promise<string[]> {
  const rows = await env.DB.prepare(
    "SELECT room_id FROM room_members WHERE user_id = ? AND membership = 'join'"
  ).bind(userId).all<{ room_id: string }>();
  return rows.results.map((r) => r.room_id);
}

export async function getInvitedRoomIds(
  env: Env,
  userId: string
): Promise<string[]> {
  const rows = await env.DB.prepare(
    "SELECT room_id FROM room_members WHERE user_id = ? AND membership = 'invite'"
  ).bind(userId).all<{ room_id: string }>();
  return rows.results.map((r) => r.room_id);
}

// ---------------------------------------------------------------------------
// 5. Events & Sequence Management
// ---------------------------------------------------------------------------

export async function getLatestSeq(env: Env): Promise<number> {
  const row = await env.DB.prepare(
    "SELECT seq FROM events ORDER BY seq DESC LIMIT 1"
  ).first<{ seq: number }>();
  return row?.seq ?? 0;
}

export async function getRoomLatestSeq(
  env: Env,
  roomId: string
): Promise<number> {
  const row = await env.DB.prepare(
    "SELECT seq FROM events WHERE room_id = ? ORDER BY seq DESC LIMIT 1"
  ).bind(roomId).first<{ seq: number }>();
  return row?.seq ?? 0;
}

export async function insertEvent(
  env: Env,
  input: InsertEventInput
): Promise<{ seq: number; event_id: string; event: SyncedEvent }> {
  const event_id = input.event_id || buildEventId(env.SERVER_NAME);
  const prev_seq = await getRoomLatestSeq(env, input.room_id);
  const origin_server_ts = Date.now();
  const serializedContent = JSON.stringify(input.content);

  const insertEventStmt = env.DB.prepare(
    "INSERT INTO events (event_id, room_id, sender, type, state_key, content, origin_server_ts, prev_seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
  ).bind(
    event_id,
    input.room_id,
    input.sender,
    input.type,
    input.state_key ?? null,
    serializedContent,
    origin_server_ts,
    prev_seq
  );

  let seq = 0;

  // Atomic batching for member state events
  if (input.type === "m.room.member" && input.state_key) {
    const membership = (input.content.membership as string) || "join";
    const updateMemberStmt = env.DB.prepare(
      "INSERT INTO room_members (room_id, user_id, membership) VALUES (?, ?, ?) " +
      "ON CONFLICT (room_id, user_id) DO UPDATE SET membership = excluded.membership"
    ).bind(input.room_id, input.state_key, membership);

    const [res] = await env.DB.batch([insertEventStmt, updateMemberStmt]);
    seq = Number(res.meta.last_row_id);
  } else {
    const res = await insertEventStmt.run();
    seq = Number(res.meta.last_row_id);
  }

  const event: SyncedEvent = {
    event_id,
    type: input.type,
    sender: input.sender,
    content: input.content,
    origin_server_ts,
  };
  if (input.state_key !== undefined && input.state_key !== null) {
    event.state_key = input.state_key;
  }

  return { seq, event_id, event };
}

export async function getEvent(
  env: Env,
  eventId: string
): Promise<SyncedEvent | null> {
  const row = await env.DB.prepare(
    "SELECT event_id, type, sender, content, state_key, origin_server_ts FROM events WHERE event_id = ?"
  ).bind(eventId).first<EventRow>();
  return row ? toSyncedEvent(row) : null;
}

export async function getEventRow(
  env: Env,
  eventId: string
): Promise<SeqEvent | null> {
  const row = await env.DB.prepare(
    "SELECT seq, event_id, type, sender, content, state_key, origin_server_ts FROM events WHERE event_id = ?"
  ).bind(eventId).first<EventRow>();
  return row ? { seq: Number(row.seq ?? 0), event: toSyncedEvent(row) } : null;
}

export async function getMemberEvent(
  env: Env,
  roomId: string,
  userId: string
): Promise<SyncedEvent | null> {
  const row = await env.DB.prepare(
    "SELECT event_id, type, sender, content, state_key, origin_server_ts FROM events " +
    "WHERE room_id = ? AND type = 'm.room.member' AND state_key = ? ORDER BY seq DESC LIMIT 1"
  ).bind(roomId, userId).first<EventRow>();
  return row ? toSyncedEvent(row) : null;
}

export async function getStateEvents(
  env: Env,
  roomId: string
): Promise<SyncedEvent[]> {
  const rows = await env.DB.prepare(
    "SELECT e.event_id, e.type, e.sender, e.content, e.state_key, e.origin_server_ts FROM events e " +
    "JOIN (SELECT type, state_key, MAX(seq) AS mseq FROM events WHERE room_id = ? AND state_key IS NOT NULL GROUP BY type, state_key) s " +
    "ON e.type = s.type AND e.state_key = s.state_key AND e.seq = s.mseq ORDER BY e.seq ASC"
  ).bind(roomId).all<EventRow>();
  return rows.results.map((r) => toSyncedEvent(r));
}

export async function getSingleStateEvent(
  env: Env,
  roomId: string,
  type: string,
  stateKey: string
): Promise<SyncedEvent | null> {
  const row = await env.DB.prepare(
    "SELECT event_id, type, sender, content, state_key, origin_server_ts FROM events " +
    "WHERE room_id = ? AND type = ? AND state_key = ? ORDER BY seq DESC LIMIT 1"
  ).bind(roomId, type, stateKey).first<EventRow>();
  return row ? toSyncedEvent(row) : null;
}

export async function listEventsSince(
  env: Env,
  roomId: string,
  sinceSeq: number,
  limit = 100
): Promise<SyncedEvent[]> {
  const rows = await env.DB.prepare(
    "SELECT event_id, type, sender, content, state_key, origin_server_ts FROM events " +
    "WHERE room_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?"
  ).bind(roomId, sinceSeq, limit).all<EventRow>();
  return rows.results.map((r) => toSyncedEvent(r));
}

export async function listMessages(
  env: Env,
  roomId: string,
  sinceSeq: number,
  dir: "b" | "f",
  limit: number
): Promise<SeqEvent[]> {
  if (dir === "f") {
    const rows = await env.DB.prepare(
      "SELECT seq, event_id, type, sender, content, state_key, origin_server_ts FROM events " +
      "WHERE room_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?"
    ).bind(roomId, sinceSeq, limit).all<EventRow>();
    return rows.results.map((r) => ({ seq: Number(r.seq ?? 0), event: toSyncedEvent(r) }));
  }
  const rows = await env.DB.prepare(
    "SELECT seq, event_id, type, sender, content, state_key, origin_server_ts FROM events " +
    "WHERE room_id = ? AND seq < ? ORDER BY seq DESC LIMIT ?"
  ).bind(roomId, sinceSeq, limit).all<EventRow>();
  return rows.results.map((r) => ({ seq: Number(r.seq ?? 0), event: toSyncedEvent(r) }));
}

export async function listLatestMessages(
  env: Env,
  roomId: string,
  limit = 50
): Promise<SeqEvent[]> {
  const rows = await env.DB.prepare(
    "SELECT seq, event_id, type, sender, content, state_key, origin_server_ts FROM events " +
    "WHERE room_id = ? ORDER BY seq DESC LIMIT ?"
  ).bind(roomId, limit).all<EventRow>();
  return rows.results.reverse().map((r) => ({ seq: Number(r.seq ?? 0), event: toSyncedEvent(r) }));
}

export async function scrubEvent(env: Env, eventId: string): Promise<void> {
  await env.DB.prepare("UPDATE events SET content = '{}' WHERE event_id = ?").bind(eventId).run();
}

// ---------------------------------------------------------------------------
// 6. Room Aliases
// ---------------------------------------------------------------------------

export async function getRoomAlias(
  env: Env,
  alias: string
): Promise<{ room_id: string } | null> {
  let row = await env.DB.prepare("SELECT room_id FROM room_aliases WHERE alias = ?").bind(alias).first<{ room_id: string }>();
  if (!row) {
    if (alias.includes(":localhost:")) {
      row = await env.DB.prepare("SELECT room_id FROM room_aliases WHERE alias = ?").bind(alias.replace(":localhost:", ":127.0.0.1:")).first<{ room_id: string }>();
    } else if (alias.includes(":127.0.0.1:")) {
      row = await env.DB.prepare("SELECT room_id FROM room_aliases WHERE alias = ?").bind(alias.replace(":127.0.0.1:", ":localhost:")).first<{ room_id: string }>();
    }
    if (!row && alias.startsWith("#") && alias.includes(":")) {
      const localpart = alias.substring(0, alias.indexOf(":"));
      row = await env.DB.prepare("SELECT room_id FROM room_aliases WHERE alias LIKE ? LIMIT 1").bind(`${localpart}:%`).first<{ room_id: string }>();
    }
  }
  return row;
}

export async function getRoomAliasRecord(
  env: Env,
  alias: string
): Promise<RoomAliasRow | null> {
  let row = await env.DB.prepare(
    "SELECT alias, room_id, creator, created_at FROM room_aliases WHERE alias = ?"
  ).bind(alias).first<RoomAliasRow>();
  if (!row) {
    if (alias.includes(":localhost:")) {
      row = await env.DB.prepare(
        "SELECT alias, room_id, creator, created_at FROM room_aliases WHERE alias = ?"
      ).bind(alias.replace(":localhost:", ":127.0.0.1:")).first<RoomAliasRow>();
    } else if (alias.includes(":127.0.0.1:")) {
      row = await env.DB.prepare(
        "SELECT alias, room_id, creator, created_at FROM room_aliases WHERE alias = ?"
      ).bind(alias.replace(":127.0.0.1:", ":localhost:")).first<RoomAliasRow>();
    }
    if (!row && alias.startsWith("#") && alias.includes(":")) {
      const localpart = alias.substring(0, alias.indexOf(":"));
      row = await env.DB.prepare(
        "SELECT alias, room_id, creator, created_at FROM room_aliases WHERE alias LIKE ? LIMIT 1"
      ).bind(`${localpart}:%`).first<RoomAliasRow>();
    }
  }
  return row;
}

export async function insertRoomAlias(
  env: Env,
  alias: string,
  roomId: string,
  creator: string
): Promise<{ success: boolean; conflict: boolean }> {
  try {
    const res = await env.DB.prepare(
      "INSERT INTO room_aliases (alias, room_id, creator, created_at) VALUES (?, ?, ?, ?)"
    ).bind(alias, roomId, creator, Date.now()).run();
    return { success: (res.meta.changes ?? 0) > 0, conflict: false };
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes("UNIQUE") || msg.includes("SQLITE_CONSTRAINT")) {
      return { success: false, conflict: true };
    }
    throw err;
  }
}

export async function setRoomAlias(
  env: Env,
  alias: string,
  roomId: string,
  creator: string
): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO room_aliases (alias, room_id, creator, created_at) VALUES (?, ?, ?, ?) " +
    "ON CONFLICT (alias) DO UPDATE SET room_id = excluded.room_id, creator = excluded.creator, created_at = excluded.created_at"
  ).bind(alias, roomId, creator, Date.now()).run();
}

export async function deleteRoomAlias(env: Env, alias: string): Promise<void> {
  await env.DB.prepare("DELETE FROM room_aliases WHERE alias = ?").bind(alias).run();
}

export async function getRoomAliases(env: Env, roomId: string): Promise<string[]> {
  const rows = await env.DB.prepare("SELECT alias FROM room_aliases WHERE room_id = ?").bind(roomId).all<{ alias: string }>();
  return rows.results.map((r) => r.alias);
}

// ---------------------------------------------------------------------------
// 7. Profile & Account Data
// ---------------------------------------------------------------------------

export async function setDisplayName(
  env: Env,
  userId: string,
  name: string | null
): Promise<void> {
  await env.DB.prepare("UPDATE users SET displayname = ? WHERE user_id = ?").bind(name ?? null, userId).run();
}

export async function getDisplayName(env: Env, userId: string): Promise<string | null> {
  const row = await env.DB.prepare("SELECT displayname FROM users WHERE user_id = ?").bind(userId).first<{ displayname: string | null }>();
  return row?.displayname ?? null;
}

export async function setAvatarUrl(
  env: Env,
  userId: string,
  url: string | null
): Promise<void> {
  if (url) {
    await env.KV.put(`avatar:${userId}`, url);
  } else {
    await env.KV.delete(`avatar:${userId}`);
  }
}

export async function getAvatarUrl(env: Env, userId: string): Promise<string | null> {
  return env.KV.get(`avatar:${userId}`);
}

export async function putAccountData(
  env: Env,
  userId: string,
  type: string,
  value: unknown
): Promise<void> {
  await env.KV.put(`ad:${userId}:${type}`, JSON.stringify(value));
}

export async function getAccountData(
  env: Env,
  userId: string,
  type: string
): Promise<unknown | null> {
  const raw = await env.KV.get(`ad:${userId}:${type}`);
  return raw ? (JSON.parse(raw) as unknown) : null;
}

export async function putRoomAccountData(
  env: Env,
  userId: string,
  roomId: string,
  type: string,
  value: unknown
): Promise<void> {
  await env.KV.put(`rad:${userId}:${roomId}:${type}`, JSON.stringify(value));
}

export async function getRoomAccountData(
  env: Env,
  userId: string,
  roomId: string,
  type: string
): Promise<unknown | null> {
  const raw = await env.KV.get(`rad:${userId}:${roomId}:${type}`);
  return raw ? (JSON.parse(raw) as unknown) : null;
}

// ---------------------------------------------------------------------------
// 8. Public Rooms Directory & Joined Members (M3)
// ---------------------------------------------------------------------------

export async function listPublicRooms(env: Env): Promise<PublicRoomRow[]> {
  const rows = await env.DB.prepare(
    "SELECT r.room_id, r.name, " +
    "(SELECT COUNT(*) FROM room_members rm WHERE rm.room_id = r.room_id AND rm.membership = 'join') AS cnt " +
    "FROM rooms r ORDER BY r.created_at ASC"
  ).all<{ room_id: string; name: string | null; cnt: number }>();
  return rows.results.map((r) => ({
    room_id: r.room_id,
    name: r.name,
    num_joined_members: Number(r.cnt),
  }));
}

/**
 * Retrieves joined members for a room with their displayname and avatar_url
 * Used by GET /rooms/{roomId}/joined_members
 */
export async function getJoinedMembersDetails(
  env: Env,
  roomId: string
): Promise<Record<string, { display_name: string | null; avatar_url: string | null }>> {
  const rows = await env.DB.prepare(
    "SELECT rm.user_id, u.displayname FROM room_members rm " +
    "LEFT JOIN users u ON u.user_id = rm.user_id WHERE rm.room_id = ? AND rm.membership = 'join'"
  ).bind(roomId).all<{ user_id: string; displayname: string | null }>();

  const joined: Record<string, { display_name: string | null; avatar_url: string | null }> = {};
  await Promise.all(
    rows.results.map(async (row) => {
      const avatar = await getAvatarUrl(env, row.user_id);
      joined[row.user_id] = {
        display_name: row.displayname ?? null,
        avatar_url: avatar ?? null,
      };
    })
  );
  return joined;
}

export interface PublicRoomsFilterOptions {
  limit?: number;
  since?: string;
  searchTerm?: string;
}

export async function queryPublicRooms(
  env: Env,
  opts: PublicRoomsFilterOptions = {}
): Promise<PublicRoomsResponse> {
  const limit = Math.min(Math.max(1, opts.limit ?? 20), 100);
  const offset = opts.since ? parseInt(opts.since, 10) || 0 : 0;
  const search = opts.searchTerm?.trim().toLowerCase() || null;

  // Identify public room candidates:
  // Rooms with join_rules = 'public' OR rooms with entries in room_aliases,
  // excluding rooms explicitly set to join_rule = 'invite'
  const baseQuery = `
    FROM rooms r
    WHERE (
      EXISTS (
        SELECT 1 FROM events e
        WHERE e.room_id = r.room_id AND e.type = 'm.room.join_rules'
          AND (e.content LIKE '%"join_rule":"public"%' OR e.content LIKE '%"public"%')
      )
      OR (
        EXISTS (SELECT 1 FROM room_aliases ra WHERE ra.room_id = r.room_id)
        AND NOT EXISTS (
          SELECT 1 FROM events e WHERE e.room_id = r.room_id AND e.type = 'm.room.join_rules'
          AND (e.content LIKE '%"join_rule":"invite"%' OR e.content LIKE '%"invite"%')
        )
      )
    )
  `;

  let filterClause = "";
  const params: unknown[] = [];

  if (search) {
    filterClause = `
      AND (
        LOWER(COALESCE(r.name, '')) LIKE ?
        OR EXISTS (
          SELECT 1 FROM events e
          WHERE e.room_id = r.room_id AND e.type = 'm.room.topic'
            AND LOWER(e.content) LIKE ?
        )
        OR EXISTS (
          SELECT 1 FROM room_aliases ra
          WHERE ra.room_id = r.room_id AND LOWER(ra.alias) LIKE ?
        )
      )
    `;
    const wildcard = `%${search}%`;
    params.push(wildcard, wildcard, wildcard);
  }

  // Count total matching public rooms
  const countRow = await env.DB.prepare(`SELECT COUNT(*) AS total ${baseQuery} ${filterClause}`)
    .bind(...params)
    .first<{ total: number }>();
  const total = Number(countRow?.total ?? 0);

  // Fetch paginated candidate rooms
  const rows = await env.DB.prepare(`
    SELECT r.room_id, r.name,
      (SELECT COUNT(*) FROM room_members rm WHERE rm.room_id = r.room_id AND rm.membership = 'join') AS num_joined_members
    ${baseQuery} ${filterClause}
    ORDER BY r.created_at DESC
    LIMIT ? OFFSET ?
  `)
    .bind(...params, limit, offset)
    .all<{ room_id: string; name: string | null; num_joined_members: number }>();

  const candidateRooms = rows.results;
  if (candidateRooms.length === 0) {
    return {
      chunk: [],
      total_room_count_estimate: total,
    };
  }

  const roomIds = candidateRooms.map((r) => r.room_id);

  // Batch fetch state events
  const placeholders = roomIds.map(() => "?").join(",");
  const stateRows = await env.DB.prepare(`
    SELECT room_id, type, content
    FROM events
    WHERE room_id IN (${placeholders})
      AND type IN (
        'm.room.name',
        'm.room.topic',
        'm.room.avatar',
        'm.room.canonical_alias',
        'm.room.history_visibility',
        'm.room.guest_access',
        'm.room.create',
        'm.room.join_rules'
      )
      AND (state_key = '' OR state_key IS NULL)
    ORDER BY seq ASC
  `)
    .bind(...roomIds)
    .all<{ room_id: string; type: string; content: string }>();

  const topicMap = new Map<string, string>();
  const avatarMap = new Map<string, string>();
  const canonicalAliasMap = new Map<string, string>();
  const historyVisibilityMap = new Map<string, string>();
  const guestAccessMap = new Map<string, string>();
  const roomTypeMap = new Map<string, string>();
  const joinRuleMap = new Map<string, string>();

  for (const row of stateRows.results) {
    try {
      const parsed = JSON.parse(row.content);
      if (row.type === "m.room.topic" && typeof parsed.topic === "string") {
        topicMap.set(row.room_id, parsed.topic);
      } else if (row.type === "m.room.avatar" && typeof parsed.url === "string") {
        avatarMap.set(row.room_id, parsed.url);
      } else if (row.type === "m.room.canonical_alias" && typeof parsed.alias === "string") {
        canonicalAliasMap.set(row.room_id, parsed.alias);
      } else if (row.type === "m.room.history_visibility" && typeof parsed.history_visibility === "string") {
        historyVisibilityMap.set(row.room_id, parsed.history_visibility);
      } else if (row.type === "m.room.guest_access" && typeof parsed.guest_access === "string") {
        guestAccessMap.set(row.room_id, parsed.guest_access);
      } else if (row.type === "m.room.create" && typeof parsed.type === "string") {
        roomTypeMap.set(row.room_id, parsed.type);
      } else if (row.type === "m.room.join_rules" && typeof parsed.join_rule === "string") {
        joinRuleMap.set(row.room_id, parsed.join_rule);
      }
    } catch {}
  }

  // Fetch aliases
  const aliasRows = await env.DB.prepare(`
    SELECT room_id, alias FROM room_aliases WHERE room_id IN (${placeholders}) ORDER BY created_at ASC
  `)
    .bind(...roomIds)
    .all<{ room_id: string; alias: string }>();

  const aliasesMap = new Map<string, string[]>();
  for (const row of aliasRows.results) {
    const list = aliasesMap.get(row.room_id) || [];
    list.push(row.alias);
    aliasesMap.set(row.room_id, list);
  }

  const chunk: PublicRoomsChunk[] = [];
  for (const r of candidateRooms) {
    const jr = joinRuleMap.get(r.room_id) || "public";
    if (jr !== "public") continue;

    const roomAliases = aliasesMap.get(r.room_id) || [];
    const canonicalAlias = canonicalAliasMap.get(r.room_id) || roomAliases[0] || null;
    const historyVis = historyVisibilityMap.get(r.room_id);
    const guestAccess = guestAccessMap.get(r.room_id);

    chunk.push({
      room_id: r.room_id,
      name: r.name ?? null,
      topic: topicMap.get(r.room_id) ?? null,
      avatar_url: avatarMap.get(r.room_id) ?? null,
      canonical_alias: canonicalAlias,
      aliases: roomAliases,
      num_joined_members: Number(r.num_joined_members),
      world_readable: historyVis === "world_readable",
      guest_can_join: guestAccess === "can_join",
      join_rule: "public",
      room_type: roomTypeMap.get(r.room_id) ?? null,
    });
  }

  const res: PublicRoomsResponse = {
    chunk,
    total_room_count_estimate: total,
  };

  if (offset + limit < total) {
    res.next_batch = String(offset + limit);
  }
  if (offset > 0) {
    res.prev_batch = String(Math.max(0, offset - limit));
  }

  return res;
}

// ---------------------------------------------------------------------------
// 9. Room Hierarchy & Spaces (M3)
// ---------------------------------------------------------------------------

export interface HierarchyQueryOptions {
  limit?: number;
  maxDepth?: number;
  suggestedOnly?: boolean;
}

export async function queryRoomHierarchy(
  env: Env,
  rootRoomId: string,
  userId: string,
  opts: HierarchyQueryOptions = {}
): Promise<HierarchyResponse> {
  const limit = Math.min(Math.max(1, opts.limit ?? 20), 100);
  const maxDepth = Math.max(1, opts.maxDepth ?? 10);
  const suggestedOnly = Boolean(opts.suggestedOnly);

  const queue: Array<{ roomId: string; depth: number }> = [{ roomId: rootRoomId, depth: 0 }];
  const visited = new Set<string>();
  const rooms: HierarchyRoom[] = [];

  while (queue.length > 0 && rooms.length < limit) {
    const current = queue.shift()!;
    if (visited.has(current.roomId)) continue;
    visited.add(current.roomId);

    const room = await getRoom(env, current.roomId);
    if (!room) continue;

    // Check visibility / access permission for current room
    const isJoined = await isMember(env, current.roomId, userId);
    const joinRuleEv = await getSingleStateEvent(env, current.roomId, "m.room.join_rules", "");
    const histVisEv = await getSingleStateEvent(env, current.roomId, "m.room.history_visibility", "");
    const isPublic =
      joinRuleEv?.content?.join_rule === "public" ||
      histVisEv?.content?.history_visibility === "world_readable";

    if (!isJoined && !isPublic) {
      continue;
    }

    // Resolve room metadata
    const members = await getMembers(env, current.roomId);
    const numJoined = members.filter((m) => m.membership === "join").length;
    const topicEv = await getSingleStateEvent(env, current.roomId, "m.room.topic", "");
    const avatarEv = await getSingleStateEvent(env, current.roomId, "m.room.avatar", "");
    const aliasEv = await getSingleStateEvent(env, current.roomId, "m.room.canonical_alias", "");
    const createEv = await getSingleStateEvent(env, current.roomId, "m.room.create", "");
    const guestEv = await getSingleStateEvent(env, current.roomId, "m.room.guest_access", "");

    // Query space children state events
    const childEventsRows = await env.DB.prepare(`
      SELECT e.event_id, e.type, e.sender, e.content, e.state_key, e.origin_server_ts
      FROM events e
      JOIN (
        SELECT state_key, MAX(seq) AS max_seq
        FROM events
        WHERE room_id = ? AND type = 'm.space.child' AND state_key IS NOT NULL
        GROUP BY state_key
      ) m ON e.state_key = m.state_key AND e.seq = m.max_seq
      ORDER BY e.seq ASC
    `).bind(current.roomId).all<EventRow>();

    const childrenState: SyncedEvent[] = [];
    const childRoomIdsToQueue: string[] = [];

    for (const r of childEventsRows.results) {
      const syn = toSyncedEvent(r);
      const content = syn.content || {};
      const via = content.via;
      if (Array.isArray(via) && via.length > 0 && syn.state_key) {
        childrenState.push(syn);
        if (!suggestedOnly || content.suggested === true) {
          childRoomIdsToQueue.push(syn.state_key);
        }
      }
    }

    rooms.push({
      room_id: room.room_id,
      name: room.name ?? undefined,
      topic: typeof topicEv?.content?.topic === "string" ? topicEv.content.topic : undefined,
      avatar_url: typeof avatarEv?.content?.url === "string" ? avatarEv.content.url : null,
      canonical_alias: typeof aliasEv?.content?.alias === "string" ? aliasEv.content.alias : null,
      num_joined_members: numJoined,
      world_readable: histVisEv?.content?.history_visibility === "world_readable",
      guest_can_join: guestEv?.content?.guest_access === "can_join",
      room_type: typeof createEv?.content?.type === "string" ? createEv.content.type : null,
      children_state: childrenState,
    });

    if (current.depth < maxDepth) {
      for (const childId of childRoomIdsToQueue) {
        if (!visited.has(childId)) {
          queue.push({ roomId: childId, depth: current.depth + 1 });
        }
      }
    }
  }

  return { rooms };
}

// ---------------------------------------------------------------------------
// 10. Room State, Power Levels & Moderation (M3)
// ---------------------------------------------------------------------------

/**
 * Retrieves latest m.room.power_levels content for a room
 */
export async function getRoomPowerLevels(
  env: Env,
  roomId: string
): Promise<PowerLevelsContent | null> {
  const ev = await getSingleStateEvent(env, roomId, "m.room.power_levels", "");
  if (!ev || !ev.content || typeof ev.content !== "object") return null;
  return ev.content as PowerLevelsContent;
}

/**
 * Computes effective power level of a user in a room
 * Creator defaults to 100; other users default to users_default (0)
 */
export async function getUserPowerLevel(
  env: Env,
  roomId: string,
  userId: string
): Promise<number> {
  const pl = await getRoomPowerLevels(env, roomId);
  if (pl) {
    if (pl.users && typeof pl.users[userId] === "number") {
      return pl.users[userId];
    }
    if (typeof pl.users_default === "number") {
      return pl.users_default;
    }
  }
  const room = await getRoom(env, roomId);
  if (room && room.creator === userId) {
    return 100;
  }
  return 0;
}

/**
 * Verifies if user has sufficient power level to send a given state event type
 */
export async function canSendStateEvent(
  env: Env,
  roomId: string,
  userId: string,
  eventType: string
): Promise<boolean> {
  const userLevel = await getUserPowerLevel(env, roomId, userId);
  const pl = await getRoomPowerLevels(env, roomId);
  let requiredLevel = 50; // Matrix default state_default
  if (pl) {
    if (typeof pl.state_default === "number") {
      requiredLevel = pl.state_default;
    }
    if (pl.events && typeof pl.events[eventType] === "number") {
      requiredLevel = pl.events[eventType];
    }
  }
  return userLevel >= requiredLevel;
}

/**
 * Verifies if caller can kick target (kick PL requirement + caller PL > target PL)
 */
export async function canKick(
  env: Env,
  roomId: string,
  callerUserId: string,
  targetUserId: string
): Promise<boolean> {
  const callerLevel = await getUserPowerLevel(env, roomId, callerUserId);
  const targetLevel = await getUserPowerLevel(env, roomId, targetUserId);
  const pl = await getRoomPowerLevels(env, roomId);
  const requiredLevel = typeof pl?.kick === "number" ? pl.kick : 50;
  return callerLevel >= requiredLevel && callerLevel > targetLevel;
}

/**
 * Verifies if caller can ban target (ban PL requirement + caller PL > target PL)
 */
export async function canBan(
  env: Env,
  roomId: string,
  callerUserId: string,
  targetUserId: string
): Promise<boolean> {
  const callerLevel = await getUserPowerLevel(env, roomId, callerUserId);
  const targetLevel = await getUserPowerLevel(env, roomId, targetUserId);
  const pl = await getRoomPowerLevels(env, roomId);
  const requiredLevel = typeof pl?.ban === "number" ? pl.ban : 50;
  return callerLevel >= requiredLevel && callerLevel > targetLevel;
}

/**
 * Verifies if caller has redaction power level
 */
export async function canRedact(
  env: Env,
  roomId: string,
  callerUserId: string
): Promise<boolean> {
  const callerLevel = await getUserPowerLevel(env, roomId, callerUserId);
  const pl = await getRoomPowerLevels(env, roomId);
  const requiredLevel = typeof pl?.redact === "number" ? pl.redact : 50;
  return callerLevel >= requiredLevel;
}

/**
 * Checks if room has world_readable history visibility
 */
export async function isRoomWorldReadable(
  env: Env,
  roomId: string
): Promise<boolean> {
  const ev = await getSingleStateEvent(env, roomId, "m.room.history_visibility", "");
  return ev?.content?.history_visibility === "world_readable";
}

/**
 * Updates room name in rooms table
 */
export async function updateRoomName(
  env: Env,
  roomId: string,
  name: string | null
): Promise<void> {
  await env.DB.prepare("UPDATE rooms SET name = ? WHERE room_id = ?").bind(name, roomId).run();
}

/**
 * Unlinks room for user if left or kicked (deletes row from room_members)
 */
export async function forgetRoom(
  env: Env,
  roomId: string,
  userId: string
): Promise<void> {
  await env.DB.prepare("DELETE FROM room_members WHERE room_id = ? AND user_id = ?").bind(roomId, userId).run();
}

/**
 * Safe accessor for UserSyncDO namespace supporting both USER_SYNC and USER_SYNC_DO aliases
 */
export function getUserSyncNamespace(env: Env): DurableObjectNamespace<UserSyncDO> | null {
  return env.USER_SYNC ?? env.USER_SYNC_DO ?? null;
}

/**
 * Known state event types that must NOT be sent via /send/
 */
export const STATE_EVENT_TYPES = new Set([
  "m.room.create",
  "m.room.member",
  "m.room.power_levels",
  "m.room.join_rules",
  "m.room.history_visibility",
  "m.room.canonical_alias",
  "m.room.topic",
  "m.room.name",
  "m.room.avatar",
  "m.room.encryption",
  "m.room.guest_access",
  "m.room.server_acl",
  "m.room.pinned_events",
  "m.room.tombstone",
  "m.space.child",
  "m.space.parent",
]);

/**
 * Checks transaction ID idempotency cache in KV
 */
export async function getCachedTxnEventId(
  env: Env,
  userId: string,
  roomId: string,
  txnId: string
): Promise<string | null> {
  const raw = await env.KV.get(`txn:${userId}:${roomId}:${txnId}`);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as { event_id?: string };
    return parsed.event_id || raw;
  } catch {
    return raw;
  }
}

/**
 * Caches transaction ID mapping in KV with 24-hour TTL (86400s)
 */
export async function cacheTxnEventId(
  env: Env,
  userId: string,
  roomId: string,
  txnId: string,
  eventId: string
): Promise<void> {
  await env.KV.put(
    `txn:${userId}:${roomId}:${txnId}`,
    JSON.stringify({ event_id: eventId }),
    { expirationTtl: 86400 }
  );
}

/**
 * Asynchronously notifies room members via UserSyncDO RPC
 */
export async function notifyRoomMembers(
  env: Env,
  roomId: string,
  seq: number,
  senderId?: string,
  ctx?: ExecutionContext,
  extraUserIds?: string[]
): Promise<void> {
  const userSyncNs = getUserSyncNamespace(env);
  if (!userSyncNs) return;
  try {
    const members = await getJoinedMembers(env, roomId);
    const targetUsers = new Set(members);
    if (extraUserIds) {
      for (const u of extraUserIds) targetUsers.add(u);
    }
    const notifyTasks = Array.from(targetUsers)
      .filter((u) => !senderId || u !== senderId)
      .map((u) => {
        try {
          return userSyncNs.get(userSyncNs.idFromName(u))
            .notifyNewSeq(seq, roomId)
            .catch(() => {});
        } catch {
          return Promise.resolve();
        }
      });
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(Promise.allSettled(notifyTasks));
    }
    await Promise.allSettled(notifyTasks);
  } catch {}
}

/**
 * Dispatches real-time event notifications to all joined room members via UserSyncDO RPC
 * Ensures notification completes before/with send response for sub-150ms benchmark.
 */
export async function fanOutEventNotification(
  env: Env,
  roomId: string,
  seq: number,
  ctx?: ExecutionContext
): Promise<void> {
  const userSyncNs = getUserSyncNamespace(env);
  if (!userSyncNs) return;

  try {
    const members = await getJoinedMembers(env, roomId);
    if (!members.length) return;

    const notifyTasks = members.map((memberUserId) => {
      try {
        const doId = userSyncNs.idFromName(memberUserId);
        const stub = userSyncNs.get(doId);
        return stub.notifyNewSeq(seq, roomId);
      } catch (err) {
        return Promise.reject(err);
      }
    });

    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(Promise.allSettled(notifyTasks));
    }
    // Also await notification fan-out so recipients' DO promises resolve before/with response
    await Promise.allSettled(notifyTasks);
  } catch {}
}

/**
 * Retrieves a single event by roomId and eventId
 */
export async function getRoomEvent(
  env: Env,
  roomId: string,
  eventId: string
): Promise<SyncedEvent | null> {
  const row = await env.DB.prepare(
    "SELECT event_id, room_id, type, sender, content, state_key, origin_server_ts FROM events WHERE room_id = ? AND event_id = ?"
  ).bind(roomId, eventId).first<EventRow & { room_id: string }>();

  if (!row) return null;
  const ev = toSyncedEvent(row);
  ev.room_id = row.room_id;
  return ev;
}

/**
 * Parses a Matrix stream token (e.g. "s123" -> 123, "123" -> 123)
 */
export function parseStreamSeq(token: string | null | undefined): number | null {
  if (!token) return null;
  const s = token.startsWith("s") ? token.slice(1) : token;
  const n = parseInt(s, 10);
  return isNaN(n) ? null : n;
}

/**
 * Queries room messages for timeline pagination
 */
export async function listRoomMessages(
  env: Env,
  roomId: string,
  fromSeq: number,
  toSeq: number | null,
  dir: "b" | "f",
  limit: number
): Promise<SeqEvent[]> {
  if (limit <= 0) return [];

  if (dir === "f") {
    if (toSeq !== null) {
      const rows = await env.DB.prepare(
        "SELECT seq, event_id, type, sender, content, state_key, origin_server_ts FROM events " +
        "WHERE room_id = ? AND seq > ? AND seq <= ? ORDER BY seq ASC LIMIT ?"
      ).bind(roomId, fromSeq, toSeq, limit).all<EventRow>();
      return rows.results.map((r) => {
        const ev = toSyncedEvent(r);
        ev.room_id = roomId;
        return { seq: Number(r.seq ?? 0), event: ev };
      });
    } else {
      const rows = await env.DB.prepare(
        "SELECT seq, event_id, type, sender, content, state_key, origin_server_ts FROM events " +
        "WHERE room_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?"
      ).bind(roomId, fromSeq, limit).all<EventRow>();
      return rows.results.map((r) => {
        const ev = toSyncedEvent(r);
        ev.room_id = roomId;
        return { seq: Number(r.seq ?? 0), event: ev };
      });
    }
  } else {
    // dir === 'b'
    if (toSeq !== null) {
      const rows = await env.DB.prepare(
        "SELECT seq, event_id, type, sender, content, state_key, origin_server_ts FROM events " +
        "WHERE room_id = ? AND seq < ? AND seq >= ? ORDER BY seq DESC LIMIT ?"
      ).bind(roomId, fromSeq, toSeq, limit).all<EventRow>();
      return rows.results.map((r) => {
        const ev = toSyncedEvent(r);
        ev.room_id = roomId;
        return { seq: Number(r.seq ?? 0), event: ev };
      });
    } else {
      const rows = await env.DB.prepare(
        "SELECT seq, event_id, type, sender, content, state_key, origin_server_ts FROM events " +
        "WHERE room_id = ? AND seq < ? ORDER BY seq DESC LIMIT ?"
      ).bind(roomId, fromSeq, limit).all<EventRow>();
      return rows.results.map((r) => {
        const ev = toSyncedEvent(r);
        ev.room_id = roomId;
        return { seq: Number(r.seq ?? 0), event: ev };
      });
    }
  }
}

/**
 * User room memberships for sync
 */
export interface UserRoomMembership {
  room_id: string;
  membership: string;
}

export async function getUserRoomMemberships(
  env: Env,
  userId: string
): Promise<UserRoomMembership[]> {
  const rows = await env.DB.prepare(
    "SELECT room_id, membership FROM room_members WHERE user_id = ?"
  ).bind(userId).all<UserRoomMembership>();
  return rows.results;
}

/**
 * Retrieves events since a given sequence for a user across all joined and invited rooms
 */
export async function listEventsSinceForUser(
  env: Env,
  userId: string,
  sinceSeq: number,
  limit = 100
): Promise<Array<SyncedEvent & { room_id: string; seq: number }>> {
  const rows = await env.DB.prepare(`
    SELECT e.seq, e.event_id, e.room_id, e.type, e.sender, e.content, e.state_key, e.origin_server_ts
    FROM events e
    WHERE (
      e.room_id IN (SELECT room_id FROM room_members WHERE user_id = ?)
      OR (e.type = 'm.room.member' AND e.state_key = ?)
    )
    AND e.seq > ?
    ORDER BY e.seq ASC
    LIMIT ?
  `).bind(userId, userId, sinceSeq, limit).all<EventRow & { room_id: string }>();

  return rows.results.map((r) => ({
    ...toSyncedEvent(r),
    room_id: r.room_id,
    seq: Number(r.seq ?? 0),
  }));
}

/**
 * Sets typing indicator state in KV and notifies UserSyncDO
 */
export async function setRoomTyping(
  env: Env,
  roomId: string,
  userId: string,
  typing: boolean,
  timeoutMs = 20000
): Promise<string[]> {
  const key = `typing:${roomId}`;
  const raw = await env.KV.get(key);
  let map: Record<string, number> = {};
  if (raw) {
    try {
      map = JSON.parse(raw);
    } catch {}
  }

  if (typing) {
    map[userId] = Date.now() + timeoutMs;
  } else {
    delete map[userId];
  }

  const now = Date.now();
  const activeUsers = Object.keys(map).filter((u) => map[u] > now);

  if (activeUsers.length === 0) {
    await env.KV.delete(key);
  } else {
    const cleanMap: Record<string, number> = {};
    for (const u of activeUsers) cleanMap[u] = map[u];
    await env.KV.put(key, JSON.stringify(cleanMap), { expirationTtl: 120 });
  }

  // Notify joined members' DOs of typing indicator update
  const userSyncNs = getUserSyncNamespace(env);
  if (userSyncNs) {
    try {
      const members = await getJoinedMembers(env, roomId);
      for (const memberId of members) {
        try {
          const stub = userSyncNs.get(userSyncNs.idFromName(memberId));
          stub.setTyping(roomId, userId, typing, timeoutMs).catch(() => {});
          stub.notifyTyping(roomId, activeUsers).catch(() => {});
        } catch {}
      }
    } catch {}
  }

  return activeUsers;
}

/**
 * Retrieves active typing events for room from KV
 */
export async function getTypingEvents(
  env: Env,
  roomId: string
): Promise<SyncedEvent[]> {
  try {
    const raw = await env.KV.get(`typing:${roomId}`);
    if (!raw) return [];
    const map = JSON.parse(raw) as Record<string, number>;
    const now = Date.now();
    const activeUsers = Object.keys(map).filter((u) => map[u] > now);
    if (activeUsers.length === 0) return [];
    return [
      {
        event_id: "",
        type: "m.typing",
        sender: "",
        room_id: roomId,
        origin_server_ts: now,
        content: {
          user_ids: activeUsers,
        },
      },
    ];
  } catch {
    return [];
  }
}

/**
 * Retrieves global account data events for user from KV
 */
export async function getUserAccountDataEvents(
  env: Env,
  userId: string
): Promise<SyncedEvent[]> {
  try {
    const list = await env.KV.list({ prefix: `ad:${userId}:` });
    const events: SyncedEvent[] = [];
    for (const key of list.keys) {
      const type = key.name.replace(`ad:${userId}:`, "");
      const raw = await env.KV.get(key.name);
      if (raw) {
        try {
          events.push({
            event_id: "",
            sender: userId,
            origin_server_ts: Date.now(),
            type,
            content: JSON.parse(raw) as Record<string, unknown>,
          });
        } catch {}
      }
    }
    return events;
  } catch {
    return [];
  }
}

/**
 * Retrieves room-specific account data events for user from KV
 */
export async function getRoomAccountDataEvents(
  env: Env,
  userId: string,
  roomId: string
): Promise<SyncedEvent[]> {
  try {
    const list = await env.KV.list({ prefix: `rad:${userId}:${roomId}:` });
    const events: SyncedEvent[] = [];
    for (const key of list.keys) {
      const type = key.name.split(":").pop();
      if (!type) continue;
      const raw = await env.KV.get(key.name);
      if (raw) {
        try {
          events.push({
            event_id: "",
            sender: userId,
            room_id: roomId,
            origin_server_ts: Date.now(),
            type,
            content: JSON.parse(raw) as Record<string, unknown>,
          });
        } catch {}
      }
    }
    return events;
  } catch {
    return [];
  }
}

