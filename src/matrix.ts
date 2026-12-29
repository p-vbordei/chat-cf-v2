import type {
  AuthContext,
  CreateRoomRequest,
  Env,
  Handler,
  InviteRequest,
  InvitedRoomSync,
  JoinedRoomSync,
  LeftRoomSync,
  MessagesResponse,
  SendEventResponse,
  SyncedEvent,
  SyncResponse,
} from "./types";
import {
  createUser,
  findUserByUsername,
  findUserByUserId,
  findUserByIdentifier,
  createSession,
  resolveSession,
  deleteSession,
  deleteAllUserSessions,
  setDisplayName,
  getDisplayName,
  setAvatarUrl,
  getAvatarUrl,
  putAccountData,
  getAccountData,
  putRoomAccountData,
  getRoomAccountData,
  createRoom as storeCreateRoom,
  getRoom,
  getMember,
  isMember,
  removeMember,
  updateMembership,
  getSingleStateEvent,
  getStateEvents,
  getEvent,
  insertEvent,
  scrubEvent,
  getRoomAlias,
  getRoomAliasRecord,
  insertRoomAlias,
  setRoomAlias,
  deleteRoomAlias,
  getRoomAliases,
  getJoinedMembersDetails,
  queryPublicRooms,
  queryRoomHierarchy,
  canSendStateEvent,
  canKick,
  canBan,
  canRedact,
  isRoomWorldReadable,
  updateRoomName,
  forgetRoom,
  notifyRoomMembers,
  getUserPowerLevel,
  STATE_EVENT_TYPES,
  cacheTxnEventId,
  fanOutEventNotification,
  getCachedTxnEventId,
  getLatestSeq,
  getMemberEvent,
  getRoomAccountDataEvents,
  getRoomEvent,
  getRoomLatestSeq,
  getTypingEvents,
  getUserAccountDataEvents,
  getUserRoomMemberships,
  getUserSyncNamespace,
  listEventsSinceForUser,
  listLatestMessages,
  listRoomMessages,
  parseStreamSeq,
  setRoomTyping,
} from "./store";
import { buildMediaId, buildRoomId, buildToken, verifyPassword } from "./ids";

/**
 * Standard JSON response constructor
 */
export function json(data: unknown, status = 200, headers: HeadersInit = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json",
      ...headers,
    },
  });
}

/**
 * Standard Matrix error response constructor
 */
export function err(
  status: number,
  errcode: string,
  error: string,
  extra: Record<string, unknown> = {}
): Response {
  return json({ errcode, error, ...extra }, status);
}

/**
 * Safely decodes a URI component without throwing URIError.
 * Returns the original string if decoding fails or is malformed.
 */
export function safeDecodeURIComponent(str: string): string {
  try {
    return decodeURIComponent(str);
  } catch {
    return str;
  }
}

/**
 * GET /.well-known/matrix/client
 * Returns base URL for homeserver client connections
 */
export const wellKnownClient: Handler = async (req, _p, _u, env) => {
  const url = new URL(req.url);
  const host = (env.SERVER_NAME || url.host).replace(/^https?:\/\//, "");
  const isLocal = host.startsWith("localhost") || host.startsWith("127.0.0.1");
  const protocol = url.protocol === "http:" && isLocal ? "http://" : "https://";
  const base_url = `${protocol}${host}`;

  return json({
    "m.homeserver": {
      base_url,
    },
  });
};

/**
 * GET /.well-known/matrix/server
 * Returns homeserver delegation with standard :443 port
 */
export const wellKnownServer: Handler = async (req, _p, _u, env) => {
  const url = new URL(req.url);
  const host = (env.SERVER_NAME || url.host).replace(/^https?:\/\//, "");
  const server = host.includes(":") ? host : `${host}:443`;

  return json({
    "m.server": server,
  });
};

/**
 * GET /_matrix/client/versions
 * Advertises Matrix API version support (up to v1.11) and MSC3575 sliding sync
 */
export const versions: Handler = async () => {
  return json({
    versions: [
      "r0.0.1",
      "r0.6.1",
      "v1.1",
      "v1.2",
      "v1.3",
      "v1.4",
      "v1.5",
      "v1.6",
      "v1.7",
      "v1.8",
      "v1.9",
      "v1.10",
      "v1.11",
    ],
    unstable_features: {
      "org.matrix.msc3575": true,
    },
  });
};

/**
 * GET /_matrix/client/v3/capabilities (and /_matrix/client/{ver}/capabilities)
 * Returns server capabilities (Room version 10 default, password change enabled)
 */
export const capabilities: Handler = async () => {
  return json({
    capabilities: {
      "m.room_versions": {
        default: "10",
        available: {
          "1": "stable",
          "2": "stable",
          "3": "stable",
          "4": "stable",
          "5": "stable",
          "6": "stable",
          "7": "stable",
          "8": "stable",
          "9": "stable",
          "10": "stable",
          "11": "stable",
        },
      },
      "m.change_password": {
        enabled: true,
      },
      "m.set_displayname": {
        enabled: true,
      },
      "m.set_avatar_url": {
        enabled: true,
      },
      "m.3pid_changes": {
        enabled: true,
      },
    },
  });
};

/**
 * GET /_matrix/client/v3/login (and /_matrix/client/{ver}/login)
 * Returns supported login flows
 */
export const loginFlows: Handler = async () => {
  return json({
    flows: [
      { type: "m.login.password" },
      { type: "m.login.token" },
    ],
  });
};

/**
 * Safe JSON body parser for Cloudflare Workers
 */
export async function parseBody<T = Record<string, unknown>>(req: Request): Promise<T | null> {
  try {
    const raw = await req.text();
    if (!raw || raw.trim() === "") return {} as T;
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

// ============================================================================
// Milestone 2: Authentication & Registration Handlers
// ============================================================================

/**
 * GET /_matrix/client/v3/register/available
 * Validates format and checks uniqueness in D1. Returns { available: true }.
 */
export const registerAvailable: Handler = async (req, _p, _u, env) => {
  const url = new URL(req.url);
  const username = url.searchParams.get("username");

  if (!username) {
    return err(400, "M_MISSING_PARAM", "Missing 'username' query parameter");
  }

  // Validates username regex /^[a-z0-9._=-]+$/ and length limit (max 255 chars) -> 400 M_INVALID_USERNAME
  if (username.length > 255 || !/^[a-z0-9._=-]+$/.test(username)) {
    return err(400, "M_INVALID_USERNAME", "Username contains invalid characters or exceeds maximum length of 255 characters");
  }

  const norm = username.trim().toLowerCase();
  const existing = await findUserByUsername(env, norm);
  if (existing) {
    return err(400, "M_USER_IN_USE", "Desired user ID is in use");
  }

  return json({ available: true });
};

/**
 * POST /_matrix/client/v3/register
 * Supports open registration, UIAA dummy stage, PBKDF2 password hashing, and session issuance.
 */
export const register: Handler = async (req, _p, _u, env, ctx) => {
  const url = new URL(req.url);
  const kind = url.searchParams.get("kind") || "user";
  if (kind !== "user") {
    return err(403, "M_GUEST_ACCESS_FORBIDDEN", "Guest registration is not supported");
  }

  let body: Record<string, unknown> = {};
  try {
    body = (await req.json()) as Record<string, unknown>;
  } catch {
    return err(400, "M_BAD_JSON", "Malformed JSON request body");
  }

  // 1. Check open registration policy
  const isOpen = env.ALLOW_OPEN_REGISTRATION === "true" || env.ALLOW_OPEN_REGISTRATION === "1";
  if (!isOpen) {
    return err(403, "M_FORBIDDEN", "Registration is disabled on this server");
  }

  const authObj = body.auth && typeof body.auth === "object" ? (body.auth as Record<string, unknown>) : null;
  let username = typeof body.username === "string" ? body.username : undefined;
  let password = typeof body.password === "string" ? body.password : undefined;
  let initialDeviceName = typeof body.initial_device_display_name === "string" ? body.initial_device_display_name : undefined;
  let deviceId = typeof body.device_id === "string" ? body.device_id : undefined;

  // Restore cached credentials from KV if continuing a UIAA session
  if (authObj && typeof authObj.session === "string") {
    const sessionKey = `uiaa:${authObj.session}`;
    const savedRaw = await env.KV.get(sessionKey);
    if (savedRaw) {
      try {
        const saved = JSON.parse(savedRaw);
        if (!username && saved.username) username = saved.username;
        if (!password && saved.password) password = saved.password;
        if (!initialDeviceName && saved.initial_device_display_name) initialDeviceName = saved.initial_device_display_name;
        if (!deviceId && saved.device_id) deviceId = saved.device_id;
      } catch {}
    }
  }

  // 2. Validate username syntax, length limit (max 255 chars), and check uniqueness
  if (username !== undefined) {
    if (username.length > 255 || !/^[a-z0-9._=-]+$/.test(username)) {
      return err(400, "M_INVALID_USERNAME", "Username contains invalid characters or exceeds maximum length of 255 characters");
    }
    const norm = username.trim().toLowerCase();
    const existing = await findUserByUsername(env, norm);
    if (existing) {
      return err(400, "M_USER_IN_USE", "User ID already taken");
    }
  }

  // 3. User-Interactive Auth (UIAA) dummy stage handling
  if (!authObj) {
    if (username && password) {
      // Direct registration allowed when ALLOW_OPEN_REGISTRATION=true and credentials provided
    } else {
      // Probing or missing credentials: challenge with 401 and m.login.dummy stage
      const sessionId = buildToken("uiaa_");
      if (username || password || initialDeviceName || deviceId) {
        await env.KV.put(
          `uiaa:${sessionId}`,
          JSON.stringify({ username, password, initial_device_display_name: initialDeviceName, device_id: deviceId }),
          { expirationTtl: 900 }
        );
      }
      return json(
        {
          flows: [{ stages: ["m.login.dummy"] }],
          session: sessionId,
          params: {},
        },
        401
      );
    }
  } else {
    // Validating submitted auth stage
    if (authObj.type !== "m.login.dummy") {
      const sessionId = typeof authObj.session === "string" ? authObj.session : buildToken("uiaa_");
      if (username || password || initialDeviceName || deviceId) {
        await env.KV.put(
          `uiaa:${sessionId}`,
          JSON.stringify({ username, password, initial_device_display_name: initialDeviceName, device_id: deviceId }),
          { expirationTtl: 900 }
        );
      }
      return json(
        {
          flows: [{ stages: ["m.login.dummy"] }],
          session: sessionId,
          params: {},
        },
        401
      );
    }
  }

  if (!username) {
    return err(400, "M_MISSING_PARAM", "Missing username");
  }
  if (!password) {
    return err(400, "M_MISSING_PARAM", "Missing password");
  }

  const normUser = username.trim().toLowerCase();
  const host = (env.SERVER_NAME || url.host).replace(/^https?:\/\//, "");

  // 4. Create user in D1 (with atomic TOCTOU race handling)
  let user;
  try {
    user = await createUser(env, normUser, password, initialDeviceName, host);
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    if (
      msg.includes("UNIQUE constraint failed") ||
      msg.includes("SQLITE_CONSTRAINT") ||
      msg.includes("constraint failed")
    ) {
      return err(400, "M_USER_IN_USE", "User ID already taken");
    }
    throw e;
  }

  // 5. Generate access token syt_... and store in KV auth:${token}
  const { token, deviceId: assignedDeviceId } = await createSession(env, user.user_id, deviceId);

  // Clean up temporary UIAA session synchronously to prevent replay
  if (authObj && typeof authObj.session === "string") {
    await env.KV.delete(`uiaa:${authObj.session}`);
  }

  return json({
    user_id: user.user_id,
    access_token: token,
    home_server: host,
    device_id: assignedDeviceId,
  });
};

/**
 * POST /_matrix/client/v3/login
 * Handles m.login.password (username, full MXID, email) and m.login.token.
 */
export const login: Handler = async (req, _p, _u, env) => {
  let body: Record<string, unknown> = {};
  try {
    body = (await req.json()) as Record<string, unknown>;
  } catch {
    return err(400, "M_BAD_JSON", "Malformed JSON request body");
  }

  const url = new URL(req.url);
  const host = (env.SERVER_NAME || url.host).replace(/^https?:\/\//, "");
  const isLocal = host.startsWith("localhost") || host.startsWith("127.0.0.1");
  const protocol = url.protocol === "http:" && isLocal ? "http://" : "https://";
  const baseUrl = `${protocol}${host}`;

  const type = body.type;

  // 1. Password login
  if (type === "m.login.password") {
    let identifier: string | null = null;
    if (body.identifier && typeof body.identifier === "object") {
      const idObj = body.identifier as Record<string, unknown>;
      if (idObj.type === "m.id.user" && typeof idObj.user === "string") {
        identifier = idObj.user;
      } else if (idObj.type === "m.id.thirdparty" && idObj.medium === "email" && typeof idObj.address === "string") {
        identifier = idObj.address;
      }
    } else if (typeof body.user === "string") {
      identifier = body.user;
    } else if (typeof body.email === "string") {
      identifier = body.email;
    } else if (typeof body.address === "string") {
      identifier = body.address;
    }

    const password = typeof body.password === "string" ? body.password : null;
    if (!identifier || !password) {
      return err(403, "M_FORBIDDEN", "Invalid username or password");
    }

    const user = await findUserByIdentifier(env, identifier);
    if (!user) {
      // Execute dummy PBKDF2 verification to equalize execution time and prevent user enumeration
      await verifyPassword(
        password,
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "AAAAAAAAAAAAAAAAAAAAAA=="
      );
      return err(403, "M_FORBIDDEN", "Invalid username or password");
    }

    const valid = await verifyPassword(password, user.password_hash, user.salt);
    if (!valid) {
      return err(403, "M_FORBIDDEN", "Invalid username or password");
    }

    const deviceId = typeof body.device_id === "string" ? body.device_id : undefined;
    const { token, deviceId: assignedDeviceId } = await createSession(env, user.user_id, deviceId);

    return json({
      user_id: user.user_id,
      access_token: token,
      home_server: host,
      device_id: assignedDeviceId,
      well_known: {
        "m.homeserver": {
          base_url: baseUrl,
        },
      },
    });
  }

  // 2. Token login (m.login.token)
  if (type === "m.login.token") {
    const token = typeof body.token === "string" ? body.token.trim() : null;
    if (!token) {
      return err(403, "M_FORBIDDEN", "Invalid login token");
    }

    const existing = await resolveSession(env, token);
    let userId = existing?.userId ?? null;

    if (!userId) {
      userId = await env.KV.get(`login_token:${token}`);
      if (userId) {
        await env.KV.delete(`login_token:${token}`);
      }
    }

    if (!userId) {
      return err(403, "M_FORBIDDEN", "Invalid login token");
    }

    const deviceId = typeof body.device_id === "string" ? body.device_id : undefined;
    const { token: newSessionToken, deviceId: assignedDeviceId } = await createSession(env, userId, deviceId);

    return json({
      user_id: userId,
      access_token: newSessionToken,
      home_server: host,
      device_id: assignedDeviceId,
      well_known: {
        "m.homeserver": {
          base_url: baseUrl,
        },
      },
    });
  }

  return err(400, "M_BAD_JSON", `Unsupported login type: ${type}`);
};

/**
 * POST /_matrix/client/v3/logout
 * Invalidates the caller's session token in KV.
 */
export const logout: Handler = async (_req, _p, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }
  await deleteSession(env, session.token);
  return json({});
};

/**
 * POST /_matrix/client/v3/logout/all
 * Invalidates all active session tokens for the caller.
 */
export const logoutAll: Handler = async (_req, _p, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }
  await deleteAllUserSessions(env, session.userId);
  return json({});
};

/**
 * GET /_matrix/client/v3/account/whoami
 * Returns authenticated user ID and device ID.
 */
export const whoami: Handler = async (_req, _p, session) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }
  return json({
    user_id: session.userId,
    device_id: session.deviceId,
  });
};

// ============================================================================
// Milestone 2: Profile Management Handlers
// ============================================================================

/**
 * GET /_matrix/client/v3/profile/{userId}
 * Matrix Spec v1.9 §6.3: Retrieves combined profile (displayname, avatar_url)
 * Authentication: Not required (pub: true)
 */
export const profileGet: Handler = async (_req, params, _s, env) => {
  const user = await env.DB.prepare(
    "SELECT user_id, displayname FROM users WHERE user_id = ?"
  ).bind(params.userId).first<{ user_id: string; displayname: string | null }>();

  if (!user) {
    return err(404, "M_NOT_FOUND", "Profile not found");
  }

  const avatar = await getAvatarUrl(env, params.userId);
  const res: Record<string, string> = {};
  if (user.displayname) {
    res.displayname = user.displayname;
  }
  if (avatar) {
    res.avatar_url = avatar;
  }
  return json(res);
};

/**
 * GET /_matrix/client/v3/profile/{userId}/displayname
 * Matrix Spec v1.9 §6.1: Retrieves displayname for a user
 * Authentication: Not required (pub: true)
 */
export const profileDisplaynameGet: Handler = async (_req, params, _s, env) => {
  const user = await env.DB.prepare(
    "SELECT user_id, displayname FROM users WHERE user_id = ?"
  ).bind(params.userId).first<{ user_id: string; displayname: string | null }>();

  if (!user) {
    return err(404, "M_NOT_FOUND", "User not found");
  }

  return json({ displayname: user.displayname ?? "" });
};

/**
 * PUT /_matrix/client/v3/profile/{userId}/displayname
 * Matrix Spec v1.9 §6.1: Sets authenticated user's displayname in D1 users table
 * Authentication: Required (pub: false)
 */
export const profileDisplaynamePut: Handler = async (req, params, session, env) => {
  if (!session || session.userId !== params.userId) {
    return err(403, "M_FORBIDDEN", "You cannot set another user's profile");
  }

  const body = await parseBody<{ displayname?: string }>(req);
  if (body === null) {
    return err(400, "M_BAD_JSON", "Request body is not valid JSON");
  }

  const name = typeof body.displayname === "string" ? body.displayname.trim() : "";
  await setDisplayName(env, params.userId, name);
  return json({});
};

/**
 * GET /_matrix/client/v3/profile/{userId}/avatar_url
 * Matrix Spec v1.9 §6.2: Retrieves avatar MXC URL for a user from KV
 * Authentication: Not required (pub: true)
 */
export const profileAvatarUrlGet: Handler = async (_req, params, _s, env) => {
  const user = await env.DB.prepare(
    "SELECT user_id FROM users WHERE user_id = ?"
  ).bind(params.userId).first<{ user_id: string }>();

  if (!user) {
    return err(404, "M_NOT_FOUND", "User not found");
  }

  const avatar = await getAvatarUrl(env, params.userId);
  return json({ avatar_url: avatar ?? "" });
};

/**
 * PUT /_matrix/client/v3/profile/{userId}/avatar_url
 * Matrix Spec v1.9 §6.2: Sets authenticated user's avatar MXC URL in KV
 * Authentication: Required (pub: false)
 */
export const profileAvatarUrlPut: Handler = async (req, params, session, env) => {
  if (!session || session.userId !== params.userId) {
    return err(403, "M_FORBIDDEN", "You cannot set another user's profile");
  }

  const body = await parseBody<{ avatar_url?: string }>(req);
  if (body === null) {
    return err(400, "M_BAD_JSON", "Request body is not valid JSON");
  }

  const avatar_url = typeof body.avatar_url === "string" ? body.avatar_url.trim() : null;
  await setAvatarUrl(env, params.userId, avatar_url);
  return json({});
};

// ============================================================================
// Milestone 2: Account Data Handlers
// ============================================================================

/**
 * PUT /_matrix/client/v3/user/{userId}/account_data/{type}
 * Matrix Spec v1.9 §7.1: Sets per-user account data (e.g. m.direct) in KV
 * Authentication: Required (pub: false)
 */
export const accountDataPut: Handler = async (req, params, session, env) => {
  if (!session || session.userId !== params.userId) {
    return err(403, "M_FORBIDDEN", "Cannot modify another user's account data");
  }

  const body = await parseBody<Record<string, unknown>>(req);
  if (body === null) {
    return err(400, "M_BAD_JSON", "Request body is not valid JSON");
  }

  await putAccountData(env, params.userId, params.type, body);
  return json({});
};

/**
 * GET /_matrix/client/v3/user/{userId}/account_data/{type}
 * Matrix Spec v1.9 §7.1: Retrieves per-user account data from KV
 * Authentication: Required (pub: false)
 */
export const accountDataGet: Handler = async (_req, params, session, env) => {
  if (!session || session.userId !== params.userId) {
    return err(403, "M_FORBIDDEN", "Cannot access another user's account data");
  }

  const data = await getAccountData(env, params.userId, params.type);
  if (data === null || data === undefined) {
    return err(404, "M_NOT_FOUND", "Account data not found");
  }

  return json(data);
};

/**
 * PUT /_matrix/client/v3/user/{userId}/rooms/{roomId}/account_data/{type}
 * Matrix Spec v1.9 §7.1: Sets per-user per-room account data (e.g. m.tag) in KV
 * Authentication: Required (pub: false)
 */
export const roomAccountDataPut: Handler = async (req, params, session, env) => {
  if (!session || session.userId !== params.userId) {
    return err(403, "M_FORBIDDEN", "Cannot modify another user's room account data");
  }

  const body = await parseBody<Record<string, unknown>>(req);
  if (body === null) {
    return err(400, "M_BAD_JSON", "Request body is not valid JSON");
  }

  await putRoomAccountData(env, params.userId, params.roomId, params.type, body);
  return json({});
};

/**
 * GET /_matrix/client/v3/user/{userId}/rooms/{roomId}/account_data/{type}
 * Matrix Spec v1.9 §7.1: Retrieves per-user per-room account data from KV
 * Authentication: Required (pub: false)
 */
export const roomAccountDataGet: Handler = async (_req, params, session, env) => {
  if (!session || session.userId !== params.userId) {
    return err(403, "M_FORBIDDEN", "Cannot access another user's room account data");
  }

  const data = await getRoomAccountData(env, params.userId, params.roomId, params.type);
  if (data === null || data === undefined) {
    return err(404, "M_NOT_FOUND", "Room account data not found");
  }

  return json(data);
};

// ============================================================================
// Milestone 3: Helper & Lifecycle Handlers
// ============================================================================

async function resolveAuthContext(req: Request, env: Env): Promise<AuthContext | null> {
  let token: string | null = null;
  const header = req.headers.get("authorization");
  if (header) {
    const match = /^Bearer\s+(.+)$/i.exec(header);
    if (match) token = match[1].trim();
  }
  if (!token) {
    try {
      const url = new URL(req.url);
      const qToken = url.searchParams.get("access_token");
      if (qToken) token = qToken.trim();
    } catch {}
  }
  if (!token) return null;

  try {
    const session = await resolveSession(env, token);
    if (session) {
      return {
        userId: session.userId,
        deviceId: session.deviceId,
        token,
      };
    }
  } catch {}

  return null;
}

/**
 * Shared Room Join Logic
 * Validates room existence, ban status, and join rules (invite vs public)
 */
async function performJoin(
  env: Env,
  roomId: string,
  userId: string,
  ctx?: ExecutionContext
): Promise<Response | { room_id: string }> {
  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const currentMember = await getMember(env, roomId, userId);
  if (currentMember?.membership === "ban") {
    return err(403, "M_FORBIDDEN", "You are banned from this room");
  }

  const joinRuleEvent = await getSingleStateEvent(env, roomId, "m.room.join_rules", "");
  const joinRule = (joinRuleEvent?.content?.join_rule as string) || "public";

  if (joinRule !== "public") {
    const isCreator = room.creator === userId;
    const isInvited = currentMember?.membership === "invite";
    const isAlreadyJoined = currentMember?.membership === "join";
    if (!isCreator && !isInvited && !isAlreadyJoined) {
      return err(403, "M_FORBIDDEN", "You are not invited to this room");
    }
  }

  const displayname = await getDisplayName(env, userId);
  const avatar_url = await getAvatarUrl(env, userId);

  const memberContent: Record<string, unknown> = {
    membership: "join",
  };
  if (displayname) memberContent.displayname = displayname;
  if (avatar_url) memberContent.avatar_url = avatar_url;

  const { seq } = await insertEvent(env, {
    room_id: roomId,
    sender: userId,
    type: "m.room.member",
    state_key: userId,
    content: memberContent,
  });

  await notifyRoomMembers(env, roomId, seq, userId, ctx);

  return { room_id: roomId };
}

/**
 * POST /_matrix/client/v3/createRoom (and /_matrix/client/{ver}/createRoom)
 * Matrix Spec v1.9 §10.1: Creates room with presets, initial state, aliases & invites
 * Authentication: Required (pub: false)
 */
export const createRoomHandler: Handler = async (req, _p, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }
  const sender = session.userId;
  const body = await parseBody<CreateRoomRequest>(req);
  if (body === null) {
    return err(400, "M_BAD_JSON", "Request body is not valid JSON");
  }

  const url = new URL(req.url);
  const server = (url.host || env.SERVER_NAME).replace(/^https?:\/\//, "");

  // 1. Alias validation and conflict check
  let fullAlias: string | null = null;
  if (typeof body.room_alias_name === "string" && body.room_alias_name.trim().length > 0) {
    const aliasName = body.room_alias_name.trim();
    if (aliasName.includes(":") || aliasName.includes("#")) {
      return err(400, "M_INVALID_PARAM", "Invalid room alias localpart");
    }
    const candAlias = `#${aliasName}:${server}`;
    const existingAlias = await getRoomAlias(env, candAlias);
    if (existingAlias) {
      return err(400, "M_ROOM_IN_USE", "Room alias already exists");
    }
    fullAlias = candAlias;
  } else if (typeof (body as any).room_alias === "string" && (body as any).room_alias.startsWith("#")) {
    const candAlias = ((body as any).room_alias as string).trim();
    const existingAlias = await getRoomAlias(env, candAlias);
    if (existingAlias) {
      return err(400, "M_ROOM_IN_USE", "Room alias already exists");
    }
    fullAlias = candAlias;
  }

  // 2. Preset & join rule determination
  const preset = body.preset;
  const isPublicPreset = preset === "public_chat" || body.visibility === "public";
  const joinRule = isPublicPreset ? "public" : "invite";

  // 3. Power level initialization
  const powerLevelsContent: Record<string, unknown> = {
    users: {
      [sender]: 100,
    },
    users_default: 0,
    events: {},
    events_default: 0,
    state_default: 50,
    ban: 50,
    kick: 50,
    redact: 50,
    invite: 50,
  };

  if (preset === "trusted_private_chat" && Array.isArray(body.invite)) {
    const users = { ...(powerLevelsContent.users as Record<string, number>) };
    for (const inv of body.invite) {
      if (typeof inv === "string" && inv.trim()) {
        users[inv.trim()] = 100;
      }
    }
    powerLevelsContent.users = users;
  }

  if (body.power_level_content_override && typeof body.power_level_content_override === "object") {
    Object.assign(powerLevelsContent, body.power_level_content_override);
    if (body.power_level_content_override.users) {
      powerLevelsContent.users = {
        [sender]: 100,
        ...(body.power_level_content_override.users as Record<string, number>),
      };
    }
  }

  // 4. Room creation in D1 rooms table
  const roomId = buildRoomId(server);
  const roomName = typeof body.name === "string" ? body.name.trim() : null;
  const roomTopic = typeof body.topic === "string" ? body.topic.trim() : null;

  await storeCreateRoom(env, sender, roomName, roomId);

  // 5. Emit foundational state events in strict spec order
  // 5.1 m.room.create
  await insertEvent(env, {
    room_id: roomId,
    sender,
    type: "m.room.create",
    state_key: "",
    content: {
      creator: sender,
      room_version: body.room_version || "10",
      ...(body.creation_content || {}),
    },
  });

  // 5.2 m.room.member for creator (join)
  const creatorDisplayname = await getDisplayName(env, sender);
  const creatorAvatar = await getAvatarUrl(env, sender);
  const creatorMemberContent: Record<string, unknown> = {
    membership: "join",
  };
  if (creatorDisplayname) creatorMemberContent.displayname = creatorDisplayname;
  if (creatorAvatar) creatorMemberContent.avatar_url = creatorAvatar;

  await insertEvent(env, {
    room_id: roomId,
    sender,
    type: "m.room.member",
    state_key: sender,
    content: creatorMemberContent,
  });

  // 5.3 m.room.power_levels
  await insertEvent(env, {
    room_id: roomId,
    sender,
    type: "m.room.power_levels",
    state_key: "",
    content: powerLevelsContent,
  });

  // 5.4 m.room.join_rules
  await insertEvent(env, {
    room_id: roomId,
    sender,
    type: "m.room.join_rules",
    state_key: "",
    content: { join_rule: joinRule },
  });

  // 5.5 m.room.history_visibility
  await insertEvent(env, {
    room_id: roomId,
    sender,
    type: "m.room.history_visibility",
    state_key: "",
    content: { history_visibility: "shared" },
  });

  // 5.6 m.room.guest_access (if public_chat)
  if (preset === "public_chat") {
    await insertEvent(env, {
      room_id: roomId,
      sender,
      type: "m.room.guest_access",
      state_key: "",
      content: { guest_access: "can_join" },
    });
  }

  // 5.7 m.room.name
  if (roomName) {
    await insertEvent(env, {
      room_id: roomId,
      sender,
      type: "m.room.name",
      state_key: "",
      content: { name: roomName },
    });
  }

  // 5.8 m.room.topic
  if (roomTopic) {
    await insertEvent(env, {
      room_id: roomId,
      sender,
      type: "m.room.topic",
      state_key: "",
      content: { topic: roomTopic },
    });
  }

  // 5.9 initial_state
  if (Array.isArray(body.initial_state)) {
    for (const st of body.initial_state) {
      if (st && typeof st.type === "string") {
        await insertEvent(env, {
          room_id: roomId,
          sender,
          type: st.type,
          state_key: st.state_key ?? "",
          content: st.content ?? {},
        });
      }
    }
  }

  // 5.10 Canonical alias
  if (fullAlias) {
    await setRoomAlias(env, fullAlias, roomId, sender);
    await insertEvent(env, {
      room_id: roomId,
      sender,
      type: "m.room.canonical_alias",
      state_key: "",
      content: { alias: fullAlias },
    });
  }

  // 5.11 Invites
  const isDirect = body.is_direct === true;
  if (Array.isArray(body.invite)) {
    for (const targetUserId of body.invite) {
      if (typeof targetUserId === "string" && targetUserId.trim()) {
        const tid = targetUserId.trim();
        const targetDisplayname = await getDisplayName(env, tid);
        const targetAvatar = await getAvatarUrl(env, tid);
        const inviteContent: Record<string, unknown> = {
          membership: "invite",
        };
        if (targetDisplayname) inviteContent.displayname = targetDisplayname;
        if (targetAvatar) inviteContent.avatar_url = targetAvatar;
        if (isDirect) inviteContent.is_direct = true;

        const { seq } = await insertEvent(env, {
          room_id: roomId,
          sender,
          type: "m.room.member",
          state_key: tid,
          content: inviteContent,
        });

        await notifyRoomMembers(env, roomId, seq, sender, ctx, [tid]);
      }
    }
  }

  // 5.12 Direct Room (m.direct account data)
  if (isDirect && Array.isArray(body.invite)) {
    const rawDirect = await getAccountData(env, sender, "m.direct");
    const mDirect: Record<string, string[]> =
      rawDirect && typeof rawDirect === "object" ? (rawDirect as Record<string, string[]>) : {};
    for (const inv of body.invite) {
      if (typeof inv === "string" && inv.trim()) {
        const tid = inv.trim();
        if (!Array.isArray(mDirect[tid])) {
          mDirect[tid] = [];
        }
        if (!mDirect[tid].includes(roomId)) {
          mDirect[tid].push(roomId);
        }
      }
    }
    await putAccountData(env, sender, "m.direct", mDirect);
  }

  // 6. Response
  const resp: Record<string, unknown> = { room_id: roomId };
  if (fullAlias) resp.room_alias = fullAlias;
  return json(resp);
};

/**
 * POST /_matrix/client/v3/rooms/{roomId}/join (and /_matrix/client/{ver}/rooms/{roomId}/join)
 * Matrix Spec v1.9 §10.3: Joins a room by room ID
 * Authentication: Required (pub: false)
 */
export const roomJoinHandler: Handler = async (_req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }
  const res = await performJoin(env, params.roomId, session.userId, ctx);
  if (res instanceof Response) {
    return res;
  }
  return json({ room_id: res.room_id });
};

/**
 * POST /_matrix/client/v3/join/{roomIdOrAlias} (and /_matrix/client/{ver}/join/{roomIdOrAlias})
 * Matrix Spec v1.9 §10.3: Joins a room by room ID or room alias
 * Authentication: Required (pub: false)
 */
export const joinRoomIdOrAliasHandler: Handler = async (_req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }
  let target = params.roomIdOrAlias;
  if (target.startsWith("#")) {
    const aliasRow = await getRoomAlias(env, target);
    if (!aliasRow) {
      return err(404, "M_NOT_FOUND", "Room alias not found");
    }
    target = aliasRow.room_id;
  }

  const res = await performJoin(env, target, session.userId, ctx);
  if (res instanceof Response) {
    return res;
  }
  return json({ room_id: res.room_id });
};

/**
 * POST /_matrix/client/v3/rooms/{roomId}/leave (and /_matrix/client/{ver}/rooms/{roomId}/leave)
 * Matrix Spec v1.9 §10.4: Leaves a room
 * Authentication: Required (pub: false)
 */
export const roomLeaveHandler: Handler = async (req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }
  const room = await getRoom(env, params.roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const currentMember = await getMember(env, params.roomId, session.userId);
  if (currentMember?.membership === "ban") {
    return err(403, "M_FORBIDDEN", "You are banned from this room");
  }

  const body = await parseBody<{ reason?: string }>(req);
  const leaveContent: Record<string, unknown> = {
    membership: "leave",
  };
  if (body?.reason) {
    leaveContent.reason = body.reason;
  }

  const { seq } = await insertEvent(env, {
    room_id: params.roomId,
    sender: session.userId,
    type: "m.room.member",
    state_key: session.userId,
    content: leaveContent,
  });

  await notifyRoomMembers(env, params.roomId, seq, session.userId, ctx);

  return json({});
};

/**
 * POST /_matrix/client/v3/rooms/{roomId}/invite (and /_matrix/client/{ver}/rooms/{roomId}/invite)
 * Matrix Spec v1.9 §10.3: Invites a user to a room
 * Authentication: Required (pub: false)
 */
export const roomInviteHandler: Handler = async (req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }
  const room = await getRoom(env, params.roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const senderMember = await getMember(env, params.roomId, session.userId);
  if (!senderMember || senderMember.membership !== "join") {
    return err(403, "M_FORBIDDEN", "You are not joined to this room");
  }

  // Power level verification
  const plEvent = await getSingleStateEvent(env, params.roomId, "m.room.power_levels", "");
  let senderPower = 0;
  let requiredInvitePower = 50;

  if (plEvent?.content) {
    const pl = plEvent.content;
    const users = (pl.users as Record<string, number>) || {};
    const usersDefault = typeof pl.users_default === "number" ? pl.users_default : 0;
    senderPower = users[session.userId] !== undefined ? users[session.userId] : usersDefault;
    if (typeof pl.invite === "number") {
      requiredInvitePower = pl.invite;
    }
  } else if (room.creator === session.userId) {
    senderPower = 100;
  }

  if (senderPower < requiredInvitePower) {
    return err(403, "M_FORBIDDEN", "You do not have permission to invite users to this room");
  }

  const body = await parseBody<InviteRequest>(req);
  if (!body || typeof body.user_id !== "string" || !body.user_id.trim()) {
    return err(400, "M_BAD_JSON", "Missing or invalid user_id in request body");
  }
  const targetUserId = body.user_id.trim();

  const targetMember = await getMember(env, params.roomId, targetUserId);
  if (targetMember?.membership === "ban") {
    return err(403, "M_FORBIDDEN", "Cannot invite banned user");
  }
  if (targetMember?.membership === "join") {
    return err(403, "M_FORBIDDEN", "User is already joined to this room");
  }

  const displayname = await getDisplayName(env, targetUserId);
  const avatar_url = await getAvatarUrl(env, targetUserId);

  const inviteContent: Record<string, unknown> = {
    membership: "invite",
  };
  if (displayname) inviteContent.displayname = displayname;
  if (avatar_url) inviteContent.avatar_url = avatar_url;
  if (body.reason) inviteContent.reason = body.reason;

  const { seq } = await insertEvent(env, {
    room_id: params.roomId,
    sender: session.userId,
    type: "m.room.member",
    state_key: targetUserId,
    content: inviteContent,
  });

  await notifyRoomMembers(env, params.roomId, seq, session.userId, ctx, [targetUserId]);

  return json({});
};

/**
 * GET /_matrix/client/v3/rooms/{roomId}/joined_members (and /_matrix/client/{ver}/rooms/{roomId}/joined_members)
 * Matrix Spec v1.9 §10.3: Returns map of joined member profiles
 * Authentication: Required (pub: false)
 */
export const roomJoinedMembersHandler: Handler = async (_req, params, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }
  const room = await getRoom(env, params.roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const member = await getMember(env, params.roomId, session.userId);
  if (!member || member.membership !== "join") {
    return err(403, "M_FORBIDDEN", "You are not joined to this room");
  }

  const joined = await getJoinedMembersDetails(env, params.roomId);
  return json({ joined });
};

// ============================================================================
// Milestone 3: Room Directory, Aliases & Hierarchy Handlers
// ============================================================================

/**
 * GET /_matrix/client/v3/directory/room/{roomAlias}
 * Matrix Spec v1.9 §8.1: Directory lookup by room alias
 * Authentication: Not required (pub: true)
 */
export const directoryRoomGet: Handler = async (req, params, _s, env) => {
  const roomAlias = params.roomAlias;
  if (!roomAlias || !roomAlias.startsWith("#") || !roomAlias.includes(":")) {
    return err(400, "M_INVALID_PARAM", "Invalid room alias format");
  }

  const url = new URL(req.url);
  const host = (url.host || env.SERVER_NAME).replace(/^https?:\/\//, "");

  const row = await getRoomAlias(env, roomAlias);
  if (!row) {
    return err(404, "M_NOT_FOUND", "Room alias not found");
  }

  const room = await getRoom(env, row.room_id);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  return json({
    room_id: row.room_id,
    servers: [host],
  });
};

/**
 * PUT /_matrix/client/v3/directory/room/{roomAlias}
 * Matrix Spec v1.9 §8.2: Create alias mapping for a room
 * Authentication: Required (pub: false)
 */
export const directoryRoomPut: Handler = async (req, params, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const roomAlias = params.roomAlias;
  if (!roomAlias || !roomAlias.startsWith("#") || !roomAlias.includes(":")) {
    return err(400, "M_INVALID_PARAM", "Invalid room alias format");
  }

  const url = new URL(req.url);
  const host = (url.host || env.SERVER_NAME).replace(/^https?:\/\//, "");
  const aliasDomain = roomAlias.slice(roomAlias.indexOf(":") + 1);

  if (aliasDomain !== host && aliasDomain !== env.SERVER_NAME && aliasDomain !== url.host) {
    return err(400, "M_INVALID_PARAM", "Cannot create alias for remote server");
  }

  const body = await parseBody<{ room_id?: string }>(req);
  if (!body || typeof body.room_id !== "string" || !body.room_id.startsWith("!")) {
    return err(400, "M_BAD_JSON", "Missing or invalid room_id");
  }

  const roomId = body.room_id;
  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  // Verify caller membership or room creator authority
  const isMemberOfRoom = await isMember(env, roomId, session.userId);
  if (!isMemberOfRoom && room.creator !== session.userId) {
    return err(403, "M_FORBIDDEN", "You must be a member of the room to create an alias");
  }

  // Check exclusivity per Matrix Spec v1.9 §8.2: 409 M_EXCLUSIVE if alias exists
  const existing = await getRoomAliasRecord(env, roomAlias);
  if (existing) {
    return err(409, "M_EXCLUSIVE", "Room alias already exists");
  }

  const result = await insertRoomAlias(env, roomAlias, roomId, session.userId);
  if (result.conflict) {
    return err(409, "M_EXCLUSIVE", "Room alias already exists");
  }

  return json({});
};

/**
 * DELETE /_matrix/client/v3/directory/room/{roomAlias}
 * Matrix Spec v1.9 §8.3: Delete an existing room alias
 * Authentication: Required (pub: false)
 */
export const directoryRoomDelete: Handler = async (_req, params, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const roomAlias = params.roomAlias;
  if (!roomAlias || !roomAlias.startsWith("#") || !roomAlias.includes(":")) {
    return err(400, "M_INVALID_PARAM", "Invalid room alias format");
  }

  const aliasRecord = await getRoomAliasRecord(env, roomAlias);
  if (!aliasRecord) {
    return err(404, "M_NOT_FOUND", "Room alias not found");
  }

  // Verify authority: alias creator or room admin
  let isAuthorized = aliasRecord.creator === session.userId;
  if (!isAuthorized) {
    const room = await getRoom(env, aliasRecord.room_id);
    if (room && room.creator === session.userId) {
      isAuthorized = true;
    } else {
      const pl = await getUserPowerLevel(env, aliasRecord.room_id, session.userId);
      if (pl >= 50) {
        isAuthorized = true;
      }
    }
  }

  if (!isAuthorized) {
    return err(403, "M_FORBIDDEN", "You do not have permission to delete this alias");
  }

  await deleteRoomAlias(env, roomAlias);
  return json({});
};

/**
 * GET /_matrix/client/v3/rooms/{roomId}/aliases
 * Matrix Spec v1.9 §8.4: List all registered aliases for a room
 * Authentication: pub: true (per scripts/test-e2e.ts Suite 4 line 750)
 */
export const roomAliasesGet: Handler = async (_req, params, _s, env) => {
  const roomId = params.roomId;
  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const aliases = await getRoomAliases(env, roomId);
  return json({ aliases });
};

/**
 * GET /_matrix/client/v3/publicRooms
 * Matrix Spec v1.9 §8.5: Get public room directory with query pagination
 * Authentication: Not required (pub: true)
 */
export const publicRoomsGet: Handler = async (req, _p, _s, env) => {
  const url = new URL(req.url);
  const qLimit = url.searchParams.get("limit");
  const limit = qLimit ? parseInt(qLimit, 10) || 20 : 20;
  const since = url.searchParams.get("since") || undefined;
  let searchTerm: string | undefined;

  const qFilter = url.searchParams.get("filter");
  if (qFilter) {
    try {
      const parsed = JSON.parse(qFilter);
      if (typeof parsed?.generic_search_term === "string") {
        searchTerm = parsed.generic_search_term;
      }
    } catch {}
  }

  const result = await queryPublicRooms(env, { limit, since, searchTerm });
  return json(result);
};

/**
 * POST /_matrix/client/v3/publicRooms
 * Matrix Spec v1.9 §8.5: Filter and search public room directory
 * Authentication: Not required (pub: true)
 */
export const publicRoomsPost: Handler = async (req, _p, _s, env) => {
  const url = new URL(req.url);
  let limit = 20;
  let since: string | undefined;
  let searchTerm: string | undefined;

  const body = await parseBody<{
    limit?: number;
    since?: string;
    filter?: { generic_search_term?: string };
  }>(req);

  if (body) {
    if (typeof body.limit === "number") limit = body.limit;
    if (typeof body.since === "string") since = body.since;
    if (body.filter && typeof body.filter.generic_search_term === "string") {
      searchTerm = body.filter.generic_search_term;
    }
  }

  // Fallback to query params if not provided in body
  if (limit === 20 && url.searchParams.get("limit")) {
    limit = parseInt(url.searchParams.get("limit")!, 10) || 20;
  }
  if (!since && url.searchParams.get("since")) {
    since = url.searchParams.get("since")!;
  }

  const result = await queryPublicRooms(env, { limit, since, searchTerm });
  return json(result);
};

/**
 * GET /_matrix/client/v3/rooms/{roomId}/hierarchy
 * Matrix Spec v1.9 §8.6 / MSC2946: Space hierarchy traversal
 * Authentication: Required (pub: false)
 */
export const roomHierarchyGet: Handler = async (req, params, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const roomId = params.roomId;
  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const isJoined = await isMember(env, roomId, session.userId);
  const joinRuleEv = await getSingleStateEvent(env, roomId, "m.room.join_rules", "");
  const histVisEv = await getSingleStateEvent(env, roomId, "m.room.history_visibility", "");
  const isPublic =
    joinRuleEv?.content?.join_rule === "public" ||
    histVisEv?.content?.history_visibility === "world_readable";

  if (!isJoined && !isPublic) {
    return err(403, "M_FORBIDDEN", "You do not have permission to view this room");
  }

  const url = new URL(req.url);
  const qLimit = url.searchParams.get("limit");
  const limit = qLimit ? parseInt(qLimit, 10) || 20 : 20;
  const qDepth = url.searchParams.get("max_depth");
  const maxDepth = qDepth ? parseInt(qDepth, 10) || 10 : 10;
  const suggestedOnly = url.searchParams.get("suggested_only") === "true";

  const result = await queryRoomHierarchy(env, roomId, session.userId, {
    limit,
    maxDepth,
    suggestedOnly,
  });

  return json(result);
};

// ============================================================================
// Milestone 3: Room State Management Handlers
// ============================================================================

/**
 * PUT /_matrix/client/v3/rooms/{roomId}/state/{type}/{stateKey}
 * PUT /_matrix/client/v3/rooms/{roomId}/state/{type}
 * Matrix Spec v1.9 §8.2.1: Sets room state event
 */
export const roomStatePut: Handler = async (req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const { roomId, type: eventType } = params;
  if (!roomId || !eventType) {
    return err(400, "M_MISSING_PARAM", "Missing roomId or event type");
  }

  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const isJoined = await isMember(env, roomId, session.userId);
  if (!isJoined) {
    return err(403, "M_FORBIDDEN", "You are not joined to this room");
  }

  const allowed = await canSendStateEvent(env, roomId, session.userId, eventType);
  if (!allowed) {
    return err(403, "M_FORBIDDEN", "You do not have permission to send this state event");
  }

  const content = await parseBody<Record<string, unknown>>(req);
  if (content === null) {
    return err(400, "M_BAD_JSON", "Request body is not valid JSON");
  }

  // State key defaults to empty string if omitted in URL.
  // Note: params are already safely decoded once by matchRoute in src/index.ts.
  const stateKey = params.stateKey ?? "";

  const { event_id, seq } = await insertEvent(env, {
    room_id: roomId,
    sender: session.userId,
    type: eventType,
    state_key: stateKey,
    content,
  });

  // If m.room.name, update rooms table
  if (eventType === "m.room.name") {
    const roomName = typeof content.name === "string" ? content.name : null;
    await updateRoomName(env, roomId, roomName);
  }

  // Notify waiting sync DOs
  await notifyRoomMembers(env, roomId, seq, session.userId, ctx);

  return json({ event_id });
};

/**
 * GET /_matrix/client/v3/rooms/{roomId}/state
 * Matrix Spec v1.9 §8.2.2.1: Returns snapshot of current room state
 */
export const roomStateGet: Handler = async (req, params, session, env) => {
  const roomId = params.roomId;
  if (!roomId) {
    return err(400, "M_MISSING_PARAM", "Missing roomId");
  }

  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const resolvedSession = session || (await resolveAuthContext(req, env));
  const isJoined = resolvedSession ? await isMember(env, roomId, resolvedSession.userId) : false;

  if (!isJoined) {
    const worldReadable = await isRoomWorldReadable(env, roomId);
    if (!worldReadable) {
      if (!resolvedSession) {
        return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
      }
      return err(403, "M_FORBIDDEN", "You do not have access to this room");
    }
  }

  const events = await getStateEvents(env, roomId);
  return json(events);
};

/**
 * GET /_matrix/client/v3/rooms/{roomId}/state/{type}/{stateKey}
 * GET /_matrix/client/v3/rooms/{roomId}/state/{type}
 * Matrix Spec v1.9 §8.2.2.2: Returns content of single state event
 */
export const roomStateEventGet: Handler = async (req, params, session, env) => {
  const { roomId, type: eventType } = params;
  if (!roomId || !eventType) {
    return err(400, "M_MISSING_PARAM", "Missing roomId or event type");
  }

  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const resolvedSession = session || (await resolveAuthContext(req, env));
  const isJoined = resolvedSession ? await isMember(env, roomId, resolvedSession.userId) : false;

  if (!isJoined) {
    const worldReadable = await isRoomWorldReadable(env, roomId);
    if (!worldReadable) {
      if (!resolvedSession) {
        return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
      }
      return err(403, "M_FORBIDDEN", "You do not have access to this room");
    }
  }

  // Note: params are already safely decoded once by matchRoute in src/index.ts.
  const stateKey = params.stateKey ?? "";
  const ev = await getSingleStateEvent(env, roomId, eventType, stateKey);
  if (!ev) {
    return err(404, "M_NOT_FOUND", "State event not found");
  }

  return json(ev.content);
};

// ============================================================================
// Milestone 3: Redaction Handlers
// ============================================================================

/**
 * PUT /_matrix/client/v3/rooms/{roomId}/redact/{eventId}/{txnId}
 * PUT /_matrix/client/v3/rooms/{roomId}/redact/{eventId}
 * Matrix Spec v1.9 §8.6: Redacts an existing event
 */
export const roomRedact: Handler = async (req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const { roomId, eventId, txnId } = params;
  if (!roomId || !eventId) {
    return err(400, "M_MISSING_PARAM", "Missing roomId or eventId");
  }

  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const isJoined = await isMember(env, roomId, session.userId);
  if (!isJoined) {
    return err(403, "M_FORBIDDEN", "You are not joined to this room");
  }

  // Check txnId idempotency cache
  if (txnId) {
    const txnKey = `txn_redact:${session.userId}:${txnId}`;
    const cached = await env.KV.get(txnKey);
    if (cached) {
      try {
        return json(JSON.parse(cached));
      } catch {}
    }
  }

  const targetEv = await getEvent(env, eventId);
  if (!targetEv) {
    return err(404, "M_NOT_FOUND", "Target event not found");
  }

  const isSender = targetEv.sender === session.userId;
  const hasRedactPower = await canRedact(env, roomId, session.userId);
  if (!isSender && !hasRedactPower) {
    return err(403, "M_FORBIDDEN", "You do not have permission to redact this event");
  }

  const body = await parseBody<{ reason?: string }>(req);
  const reason = typeof body?.reason === "string" ? body.reason.trim() : undefined;

  // Scrub target event in D1
  await scrubEvent(env, eventId);

  // Insert m.room.redaction event
  const content: Record<string, unknown> = { redacts: eventId };
  if (reason) content.reason = reason;

  const { event_id, seq } = await insertEvent(env, {
    room_id: roomId,
    sender: session.userId,
    type: "m.room.redaction",
    content,
  });

  if (txnId) {
    await env.KV.put(
      `txn_redact:${session.userId}:${txnId}`,
      JSON.stringify({ event_id }),
      { expirationTtl: 86400 }
    );
  }

  await notifyRoomMembers(env, roomId, seq, session.userId, ctx);

  return json({ event_id });
};

// ============================================================================
// Milestone 3: Room Moderation Handlers
// ============================================================================

/**
 * POST /_matrix/client/v3/rooms/{roomId}/kick
 * Matrix Spec v1.9 §9.2.1: Kicks target user from room
 */
export const roomKick: Handler = async (req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const roomId = params.roomId;
  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const isJoined = await isMember(env, roomId, session.userId);
  if (!isJoined) {
    return err(403, "M_FORBIDDEN", "You are not joined to this room");
  }

  const body = await parseBody<{ user_id?: string; reason?: string }>(req);
  if (!body || typeof body.user_id !== "string" || !body.user_id.trim()) {
    return err(400, "M_BAD_JSON", "Missing 'user_id' in request body");
  }

  const targetUserId = body.user_id.trim();
  const reason = typeof body.reason === "string" ? body.reason.trim() : undefined;

  const targetMember = await getMember(env, roomId, targetUserId);
  if (!targetMember || (targetMember.membership !== "join" && targetMember.membership !== "invite")) {
    return err(403, "M_FORBIDDEN", "Target user is not in the room");
  }

  const allowed = await canKick(env, roomId, session.userId, targetUserId);
  if (!allowed) {
    return err(403, "M_FORBIDDEN", "You do not have permission to kick this user");
  }

  await removeMember(env, roomId, targetUserId);

  const displayname = await getDisplayName(env, targetUserId);
  const avatar_url = await getAvatarUrl(env, targetUserId);
  const memberContent: Record<string, unknown> = { membership: "leave" };
  if (displayname) memberContent.displayname = displayname;
  if (avatar_url) memberContent.avatar_url = avatar_url;
  if (reason) memberContent.reason = reason;

  const { seq } = await insertEvent(env, {
    room_id: roomId,
    sender: session.userId,
    type: "m.room.member",
    state_key: targetUserId,
    content: memberContent,
  });

  await notifyRoomMembers(env, roomId, seq, session.userId, ctx, [targetUserId]);

  return json({});
};

/**
 * POST /_matrix/client/v3/rooms/{roomId}/ban
 * Matrix Spec v1.9 §9.2.2: Bans target user from room
 */
export const roomBan: Handler = async (req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const roomId = params.roomId;
  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const isJoined = await isMember(env, roomId, session.userId);
  if (!isJoined) {
    return err(403, "M_FORBIDDEN", "You are not joined to this room");
  }

  const body = await parseBody<{ user_id?: string; reason?: string }>(req);
  if (!body || typeof body.user_id !== "string" || !body.user_id.trim()) {
    return err(400, "M_BAD_JSON", "Missing 'user_id' in request body");
  }

  const targetUserId = body.user_id.trim();
  const reason = typeof body.reason === "string" ? body.reason.trim() : undefined;

  const allowed = await canBan(env, roomId, session.userId, targetUserId);
  if (!allowed) {
    return err(403, "M_FORBIDDEN", "You do not have permission to ban this user");
  }

  await updateMembership(env, roomId, targetUserId, "ban");

  const displayname = await getDisplayName(env, targetUserId);
  const avatar_url = await getAvatarUrl(env, targetUserId);
  const memberContent: Record<string, unknown> = { membership: "ban" };
  if (displayname) memberContent.displayname = displayname;
  if (avatar_url) memberContent.avatar_url = avatar_url;
  if (reason) memberContent.reason = reason;

  const { seq } = await insertEvent(env, {
    room_id: roomId,
    sender: session.userId,
    type: "m.room.member",
    state_key: targetUserId,
    content: memberContent,
  });

  await notifyRoomMembers(env, roomId, seq, session.userId, ctx, [targetUserId]);

  return json({});
};

/**
 * POST /_matrix/client/v3/rooms/{roomId}/unban
 * Matrix Spec v1.9 §9.2.3: Unbans target user from room
 */
export const roomUnban: Handler = async (req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const roomId = params.roomId;
  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const isJoined = await isMember(env, roomId, session.userId);
  if (!isJoined) {
    return err(403, "M_FORBIDDEN", "You are not joined to this room");
  }

  const body = await parseBody<{ user_id?: string; reason?: string }>(req);
  if (!body || typeof body.user_id !== "string" || !body.user_id.trim()) {
    return err(400, "M_BAD_JSON", "Missing 'user_id' in request body");
  }

  const targetUserId = body.user_id.trim();
  const reason = typeof body.reason === "string" ? body.reason.trim() : undefined;

  const allowed = await canBan(env, roomId, session.userId, targetUserId);
  if (!allowed) {
    return err(403, "M_FORBIDDEN", "You do not have permission to unban this user");
  }

  await updateMembership(env, roomId, targetUserId, "leave");

  const displayname = await getDisplayName(env, targetUserId);
  const avatar_url = await getAvatarUrl(env, targetUserId);
  const memberContent: Record<string, unknown> = { membership: "leave" };
  if (displayname) memberContent.displayname = displayname;
  if (avatar_url) memberContent.avatar_url = avatar_url;
  if (reason) memberContent.reason = reason;

  const { seq } = await insertEvent(env, {
    room_id: roomId,
    sender: session.userId,
    type: "m.room.member",
    state_key: targetUserId,
    content: memberContent,
  });

  await notifyRoomMembers(env, roomId, seq, session.userId, ctx);

  return json({});
};

/**
 * POST /_matrix/client/v3/rooms/{roomId}/forget
 * Matrix Spec v1.9 §9.3.3: Removes room from user's room list if left or kicked
 */
export const roomForget: Handler = async (_req, params, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const roomId = params.roomId;
  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const member = await getMember(env, roomId, session.userId);
  if (member && member.membership === "join") {
    return err(400, "M_UNKNOWN", "User must have left the room before forgetting it");
  }

  await forgetRoom(env, roomId, session.userId);
  return json({});
};

// ============================================================================
// Milestone 4: Event Sending, Idempotency, Timeline, Sync & Ephemeral Typing
// ============================================================================

/**
 * PUT /_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}
 * Matrix Spec v1.9 §8.3: Send message/ephemeral event with txnId idempotency
 * Authentication: Required (pub: false)
 */
export const roomSendEventHandler: Handler = async (req, params, session, env, ctx) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const { roomId, eventType, txnId } = params;
  if (!roomId || !eventType || !txnId) {
    return err(400, "M_MISSING_PARAM", "Missing roomId, eventType, or txnId");
  }

  // Reject state events sent to /send/ route (Suite 5.10 test)
  if (STATE_EVENT_TYPES.has(eventType)) {
    return err(400, "M_BAD_STATE", "Cannot send state event to /send endpoint. Use /state instead.");
  }

  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const joined = await isMember(env, roomId, session.userId);
  if (!joined) {
    return err(403, "M_FORBIDDEN", "You are not joined to this room");
  }

  // 1. Transaction ID Idempotency Check (KV cache)
  const cachedEventId = await getCachedTxnEventId(env, session.userId, roomId, txnId);
  if (cachedEventId) {
    return json({ event_id: cachedEventId });
  }

  // 2. Parse request body
  const body = await parseBody<Record<string, unknown>>(req);
  if (body === null) {
    return err(400, "M_BAD_JSON", "Request body is not valid JSON");
  }

  // 3. Insert event into D1 with monotonic seq
  const { event_id, seq } = await insertEvent(env, {
    room_id: roomId,
    sender: session.userId,
    type: eventType,
    content: body,
  });

  // 4. Cache event_id for txnId in KV (24-hour TTL)
  await cacheTxnEventId(env, session.userId, roomId, txnId, event_id);

  // 5. Fan-out notification via UserSyncDO RPC (ensuring completion for sub-150ms latency)
  await fanOutEventNotification(env, roomId, seq, ctx);

  return json({ event_id });
};

/**
 * GET /_matrix/client/v3/rooms/{roomId}/messages
 * Matrix Spec v1.9 §10.4: Paginates room event timeline
 * Authentication: Permissive (pub: true)
 */
export const roomMessagesHandler: Handler = async (req, params, session, env) => {
  const roomId = params.roomId;
  if (!roomId) {
    return err(400, "M_MISSING_PARAM", "Missing roomId");
  }

  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const resolvedSession = session || (await resolveAuthContext(req, env));
  const isJoined = resolvedSession ? await isMember(env, roomId, resolvedSession.userId) : false;

  if (!isJoined) {
    const worldReadable = await isRoomWorldReadable(env, roomId);
    if (!worldReadable) {
      if (!resolvedSession) {
        return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
      }
      return err(403, "M_FORBIDDEN", "You do not have access to this room");
    }
  }

  const url = new URL(req.url);
  const dir = url.searchParams.get("dir") || "b";
  if (dir !== "b" && dir !== "f") {
    return err(400, "M_INVALID_PARAM", "Query parameter 'dir' must be 'b' or 'f'");
  }

  // Parse and safely clamp limit
  // Test 5.11 requirement: Negative limit (e.g. limit=-10) must be clamped to <= 1
  let limit = parseInt(url.searchParams.get("limit") || "10", 10);
  if (isNaN(limit) || limit < 0) {
    limit = 0;
  } else {
    limit = Math.min(limit, 100);
  }

  const fromParam = url.searchParams.get("from");
  const toParam = url.searchParams.get("to");
  const fromSeqParsed = parseStreamSeq(fromParam);
  const toSeqParsed = parseStreamSeq(toParam);

  let fromSeq: number;
  if (dir === "b") {
    if (fromSeqParsed === null) {
      fromSeq = (await getRoomLatestSeq(env, roomId)) + 1;
    } else {
      fromSeq = fromSeqParsed;
    }
  } else {
    if (fromSeqParsed === null) {
      fromSeq = 0;
    } else {
      fromSeq = fromSeqParsed;
    }
  }

  const chunkEvents = await listRoomMessages(env, roomId, fromSeq, toSeqParsed, dir, limit);
  const start = `s${fromSeq}`;
  let end = start;
  if (chunkEvents.length > 0) {
    end = `s${chunkEvents[chunkEvents.length - 1].seq}`;
  }

  return json({
    chunk: chunkEvents.map((c) => c.event),
    start,
    end,
  });
};

/**
 * GET /_matrix/client/v3/rooms/{roomId}/event/{eventId}
 * Matrix Spec v1.9 §8.2.2.1: Retrieves a single event by ID
 * Authentication: Permissive (pub: true)
 */
export const roomGetEventHandler: Handler = async (req, params, session, env) => {
  const { roomId, eventId } = params;
  if (!roomId || !eventId) {
    return err(400, "M_MISSING_PARAM", "Missing roomId or eventId");
  }

  const room = await getRoom(env, roomId);
  if (!room) {
    return err(404, "M_NOT_FOUND", "Room not found");
  }

  const resolvedSession = session || (await resolveAuthContext(req, env));
  const isJoined = resolvedSession ? await isMember(env, roomId, resolvedSession.userId) : false;

  if (!isJoined) {
    const worldReadable = await isRoomWorldReadable(env, roomId);
    if (!worldReadable) {
      if (!resolvedSession) {
        return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
      }
      return err(403, "M_FORBIDDEN", "You do not have access to this room");
    }
  }

  const event = await getRoomEvent(env, roomId, eventId);
  if (!event) {
    return err(404, "M_NOT_FOUND", "Event not found");
  }

  return json(event);
};

/**
 * GET /_matrix/client/v3/sync
 * Matrix Spec v1.9 §13.2.2: Event-driven sync endpoint with long-polling
 * Authentication: Required (pub: false)
 */
export const syncHandler: Handler = async (req, _p, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const url = new URL(req.url);
  const sinceParam = url.searchParams.get("since") || "";
  const timeoutParam = url.searchParams.get("timeout");
  const timeoutMs = Math.min(Math.max(parseInt(timeoutParam || "0", 10) || 0, 0), 30000);
  const fullState = url.searchParams.get("full_state") === "true";

  const isInitial = !sinceParam || !/^s\d+$/i.test(sinceParam);
  const fromSeq = isInitial ? 0 : parseInt(sinceParam.slice(1), 10) || 0;

  // 1. Initial Sync
  if (isInitial) {
    const maxSeq = await getLatestSeq(env);
    const memberships = await getUserRoomMemberships(env, session.userId);
    const joined = memberships.filter((m) => m.membership === "join").map((m) => m.room_id);
    const invited = memberships.filter((m) => m.membership === "invite").map((m) => m.room_id);

    const join: Record<string, JoinedRoomSync> = {};
    for (const roomId of joined) {
      const stateEvents = await getStateEvents(env, roomId);
      const latestMsgs = await listLatestMessages(env, roomId, 20);
      const timelineEvents = latestMsgs.map((m) => {
        m.event.room_id = roomId;
        return m.event;
      });
      const prevBatch = latestMsgs.length > 0 ? `s${latestMsgs[0].seq}` : "s0";
      const typing = await getTypingEvents(env, roomId);
      const roomAd = await getRoomAccountDataEvents(env, session.userId, roomId);

      join[roomId] = {
        state: { events: stateEvents },
        timeline: { events: timelineEvents, prev_batch: prevBatch, limited: true },
        ephemeral: { events: typing },
        unread_notifications: { notification_count: 0, highlight_count: 0 },
        account_data: { events: roomAd },
      };
    }

    const invite: Record<string, InvitedRoomSync> = {};
    for (const roomId of invited) {
      const memberEv = await getMemberEvent(env, roomId, session.userId);
      const roomState = await getStateEvents(env, roomId);
      const filteredState = roomState.filter((e) =>
        ["m.room.name", "m.room.create", "m.room.join_rules", "m.room.topic", "m.room.avatar", "m.room.canonical_alias"].includes(e.type)
      );
      invite[roomId] = {
        invite_state: { events: memberEv ? [memberEv, ...filteredState] : filteredState },
      };
    }

    const globalAd = await getUserAccountDataEvents(env, session.userId);

    // Clear any pending ephemeral typing flag in UserSyncDO since initial sync delivers current state
    const userSyncNs = getUserSyncNamespace(env);
    if (userSyncNs) {
      userSyncNs.get(userSyncNs.idFromName(session.userId)).clearPendingTyping().catch(() => {});
    }

    const response: SyncResponse = {
      next_batch: `s${maxSeq}`,
      rooms: { join, invite, leave: {} },
      presence: { events: [] },
      account_data: { events: globalAd },
      to_device: { events: [] },
      device_lists: { changed: [], left: [] },
    };
    return json(response);
  }

  // 2. Incremental Sync
  let currentMaxSeq = await getLatestSeq(env);

  // If no new events in DB, check timeout
  if (currentMaxSeq <= fromSeq) {
    if (timeoutMs <= 0) {
      // Non-blocking: check if any active ephemeral typing events exist
      const memberships = await getUserRoomMemberships(env, session.userId);
      const joined = memberships.filter((m) => m.membership === "join").map((m) => m.room_id);
      const join: Record<string, JoinedRoomSync> = {};
      for (const roomId of joined) {
        const typing = await getTypingEvents(env, roomId);
        if (typing.length > 0) {
          join[roomId] = {
            ephemeral: { events: typing },
            timeline: { events: [], prev_batch: sinceParam, limited: false },
            state: { events: [] },
            unread_notifications: { notification_count: 0, highlight_count: 0 },
            account_data: { events: [] },
          };
        }
      }

      // Clear any pending ephemeral typing flag in UserSyncDO since we delivered current state
      const userSyncNs = getUserSyncNamespace(env);
      if (userSyncNs) {
        userSyncNs.get(userSyncNs.idFromName(session.userId)).clearPendingTyping().catch(() => {});
      }

      return json({
        next_batch: sinceParam,
        rooms: { join, invite: {}, leave: {} },
        presence: { events: [] },
        account_data: { events: [] },
        to_device: { events: [] },
        device_lists: { changed: [], left: [] },
      });
    }

    // Long-polling: park request in UserSyncDO actor
    const userSyncNs = getUserSyncNamespace(env);
    if (userSyncNs) {
      const waitId = crypto.randomUUID();
      const userDo = userSyncNs.get(userSyncNs.idFromName(session.userId));

      // Hook abort signal
      req.signal?.addEventListener("abort", () => {
        userDo.cancelWait(waitId).catch(() => {});
      });

      const wokeSeq = await userDo.waitForNewSeq(waitId, fromSeq, timeoutMs);
      if (wokeSeq <= fromSeq) {
        // Timed out or woken by ephemeral typing notification:
        // Query active typing events for joined rooms so client receives ephemeral updates
        const postMemberships = await getUserRoomMemberships(env, session.userId);
        const postJoined = postMemberships.filter((m) => m.membership === "join").map((m) => m.room_id);
        const postJoin: Record<string, JoinedRoomSync> = {};
        for (const roomId of postJoined) {
          const typing = await getTypingEvents(env, roomId);
          if (typing.length > 0) {
            postJoin[roomId] = {
              ephemeral: { events: typing },
              timeline: { events: [], prev_batch: sinceParam, limited: false },
              state: { events: [] },
              unread_notifications: { notification_count: 0, highlight_count: 0 },
              account_data: { events: [] },
            };
          }
        }

        return json({
          next_batch: sinceParam,
          rooms: { join: postJoin, invite: {}, leave: {} },
          presence: { events: [] },
          account_data: { events: [] },
          to_device: { events: [] },
          device_lists: { changed: [], left: [] },
        });
      }

      currentMaxSeq = wokeSeq;
    }
  }

  // Assemble incremental delta
  const newEvents = await listEventsSinceForUser(env, session.userId, fromSeq, 100);
  const memberships = await getUserRoomMemberships(env, session.userId);
  const joinedRooms = new Set(memberships.filter((m) => m.membership === "join").map((m) => m.room_id));

  const join: Record<string, JoinedRoomSync> = {};
  const invite: Record<string, InvitedRoomSync> = {};
  const leave: Record<string, LeftRoomSync> = {};

  for (const ev of newEvents) {
    const rid = ev.room_id;
    if (ev.type === "m.room.member" && ev.state_key === session.userId) {
      const mem = ev.content?.membership as string;
      if (mem === "invite") {
        const roomState = await getStateEvents(env, rid);
        invite[rid] = {
          invite_state: {
            events: [ev, ...roomState.filter((s) =>
              ["m.room.name", "m.room.create", "m.room.join_rules", "m.room.topic", "m.room.avatar"].includes(s.type)
            )],
          },
        };
        continue;
      } else if (mem === "leave" || mem === "ban") {
        leave[rid] = { timeline: { events: [ev], prev_batch: `s${ev.seq}` } };
        continue;
      }
    }

    if (joinedRooms.has(rid)) {
      if (!join[rid]) {
        join[rid] = {
          timeline: { events: [], prev_batch: `s${fromSeq}`, limited: false },
          state: { events: [] },
          ephemeral: { events: [] },
          unread_notifications: { notification_count: 0, highlight_count: 0 },
        };
      }
      join[rid].timeline!.events.push(ev);
      if (fullState && ev.state_key !== undefined) {
        join[rid].state!.events.push(ev);
      }
    }
  }

  // Populate active ephemeral typing for joined rooms
  for (const rid of joinedRooms) {
    const typing = await getTypingEvents(env, rid);
    if (typing.length > 0) {
      if (!join[rid]) {
        join[rid] = {
          timeline: { events: [], prev_batch: `s${fromSeq}`, limited: false },
          state: { events: [] },
          ephemeral: { events: typing },
          unread_notifications: { notification_count: 0, highlight_count: 0 },
        };
      } else {
        join[rid].ephemeral = { events: typing };
      }
    }
  }

  const finalMaxSeq = Math.max(currentMaxSeq, ...newEvents.map((e) => e.seq), fromSeq);

  // Clear any pending ephemeral typing flag in UserSyncDO since we delivered current state
  const userSyncNs = getUserSyncNamespace(env);
  if (userSyncNs) {
    userSyncNs.get(userSyncNs.idFromName(session.userId)).clearPendingTyping().catch(() => {});
  }

  return json({
    next_batch: `s${finalMaxSeq}`,
    rooms: { join, invite, leave },
    presence: { events: [] },
    account_data: { events: [] },
    to_device: { events: [] },
    device_lists: { changed: [], left: [] },
  });
};

/**
 * PUT /_matrix/client/v3/rooms/{roomId}/typing/{userId}
 * Matrix Spec v1.9 §13.8.1: Ephemeral typing indicators
 * Authentication: Required (pub: false)
 */
export const roomTypingPut: Handler = async (req, params, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const roomId = params.roomId;
  const targetUserId = params.userId;

  // 1. Sender validation
  if (session.userId !== targetUserId) {
    return err(403, "M_FORBIDDEN", "Cannot set typing status for another user");
  }

  // 2. Room membership validation
  const isJoined = await isMember(env, roomId, session.userId);
  if (!isJoined) {
    return err(403, "M_FORBIDDEN", "You are not joined to this room");
  }

  // 3. Body validation
  const body = await parseBody<{ typing: boolean; timeout?: number }>(req);
  if (!body || typeof body.typing !== "boolean") {
    return err(400, "M_BAD_JSON", "Missing or invalid typing parameter");
  }

  const timeoutMs = Math.min(Math.max(body.timeout ?? 20000, 1000), 120000);

  // 4. Update typing state in KV and UserSyncDO
  await setRoomTyping(env, roomId, session.userId, body.typing, timeoutMs);

  return json({});
};

// ============================================================================
// Milestone 5: Media Repository (R2 Storage & Streaming)
// ============================================================================

export const MAX_MEDIA_BYTES = 10 * 1024 * 1024; // 10 MB

/**
 * GET /_matrix/client/v3/media/config
 * GET /_matrix/media/v3/config
 * Returns maximum upload size limits.
 */
export const mediaConfig: Handler = async () => {
  return json({
    "m.upload.size": MAX_MEDIA_BYTES,
    upload_size: MAX_MEDIA_BYTES,
  });
};

/**
 * POST /_matrix/client/v3/media/upload
 * POST /_matrix/media/v3/upload
 * Binary upload to Cloudflare R2 with fallback to KV.
 */
export const mediaUpload: Handler = async (req, _params, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const buf = await req.arrayBuffer();
  if (buf.byteLength > MAX_MEDIA_BYTES) {
    return err(413, "M_TOO_LARGE", "Media exceeds the 10 MB limit");
  }

  const url = new URL(req.url);
  const rawFileName = url.searchParams.get("filename") ?? undefined;
  const fileName = rawFileName ? decodeURIComponent(rawFileName) : undefined;
  const contentType = req.headers.get("content-type") || "application/octet-stream";

  const mediaId = buildMediaId();
  const server = env.SERVER_NAME || "localhost:8788";

  if (env.MEDIA) {
    await env.MEDIA.put(mediaId, buf, {
      httpMetadata: { contentType },
      customMetadata: {
        fileName: fileName ?? "",
        uploader: session.userId,
      },
    });
  } else {
    const bytes = new Uint8Array(buf);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 8192) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
    }
    await env.KV.put(
      `media:${mediaId}`,
      JSON.stringify({
        contentType,
        fileName,
        base64: btoa(binary),
      }),
      { expirationTtl: 2592000 }
    );
  }

  return json({
    content_uri: `mxc://${server}/${mediaId}`,
  });
};

/**
 * Common getter for media download and thumbnails
 */
async function mediaGet(env: Env, mediaId: string, requestedFileName?: string): Promise<Response> {
  let bodyData: BodyInit | null = null;
  let contentType = "application/octet-stream";
  let storedFileName: string | undefined;

  if (env.MEDIA) {
    const obj = await env.MEDIA.get(mediaId);
    if (obj) {
      bodyData = obj.body;
      contentType = obj.httpMetadata?.contentType ?? "application/octet-stream";
      storedFileName = obj.customMetadata?.fileName;
    }
  }

  if (!bodyData) {
    const raw = await env.KV.get(`media:${mediaId}`);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as { contentType?: string; fileName?: string; base64?: string };
        contentType = parsed.contentType || "application/octet-stream";
        storedFileName = parsed.fileName;
        if (parsed.base64) {
          const binary = atob(parsed.base64);
          const bytes = new Uint8Array(binary.length);
          for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
          bodyData = bytes.buffer;
        }
      } catch {}
    }
  }

  if (!bodyData) {
    return err(404, "M_NOT_FOUND", "Media not found");
  }

  const effectiveFileName = requestedFileName || storedFileName;
  const headers: Record<string, string> = {
    "content-type": contentType,
  };

  if (effectiveFileName) {
    headers["content-disposition"] = `inline; filename="${effectiveFileName}"`;
  }

  return new Response(bodyData, { headers });
}

export const mediaDownload: Handler = async (_req, params, _session, env) => {
  const mediaId = params.mediaId;
  const fileName = params.filename ?? params.fileName;
  return mediaGet(env, mediaId, fileName);
};

export const mediaThumbnail: Handler = async (_req, params, _session, env) => {
  const mediaId = params.mediaId;
  const fileName = params.filename ?? params.fileName;
  return mediaGet(env, mediaId, fileName);
};

// ============================================================================
// Milestone 5: VoIP & WebRTC Calling (TURN Credentials)
// ============================================================================

/**
 * GET /_matrix/client/v3/voip/turnServer
 * GET /_matrix/client/{ver}/voip/turnServer
 * Matrix Spec v1.9 §13.13: Ephemeral TURN credentials for WebRTC calling
 */
export const turnServerHandler: Handler = async (_req, _params, session, env) => {
  if (!session) {
    return err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token");
  }

  const ttl = 86400;
  const nowSec = Math.floor(Date.now() / 1000);
  const expiry = nowSec + ttl;
  const username = `${expiry}:${session.userId}`;
  const secret = env.TURN_SHARED_SECRET || "default_turn_secret_for_chat_cf_dev";

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(username));
  const password = btoa(String.fromCharCode(...new Uint8Array(sig)));

  let uris = ["turn:turn.matrix.org:3478?transport=udp", "turn:turn.matrix.org:3478?transport=tcp"];
  if (env.TURN_URIS) {
    uris = env.TURN_URIS.split(",").map((u) => u.trim()).filter(Boolean);
  }

  return json({
    username,
    password,
    ttl,
    uris,
  });
};



