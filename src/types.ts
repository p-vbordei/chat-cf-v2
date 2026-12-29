import type { DurableObject } from "cloudflare:workers";

// ============================================================================
// 1. Cloudflare Environment Bindings & DO RPC
// ============================================================================

export interface UserSyncRpc {
  waitForNewSeq(currentSeq: number, timeoutMs: number): Promise<number>;
  waitForNewSeq(waitId: string, sinceSeq: number, timeoutMs: number): Promise<number>;
  cancelWait(waitId: string): Promise<void>;
  notifyNewSeq(seq: number, roomId?: string): Promise<void>;
  setTyping(roomId: string, userId: string, typing: boolean, timeoutMs: number): Promise<void>;
  getTyping(roomId: string): Promise<string[]>;
  getAllTyping(): Promise<Record<string, string[]>>;
  notifyTyping(roomId?: string, userIds?: string[]): Promise<void>;
  getLatestSeq(): Promise<number>;
  updateLatestSeq(seq: number): Promise<void>;
  clearPendingTyping(): Promise<void>;
}

export interface UserSyncDO extends DurableObject<Env>, UserSyncRpc {}

export interface Env {
  DB: D1Database;
  KV: KVNamespace;
  MEDIA: R2Bucket;
  USER_SYNC: DurableObjectNamespace<UserSyncDO>;
  USER_SYNC_DO?: DurableObjectNamespace<UserSyncDO>;
  SERVER_NAME: string;
  ALLOW_OPEN_REGISTRATION: string;
  TURN_URIS?: string;
  TURN_SHARED_SECRET?: string;
  MAIL_API_URL?: string;
  SYNC_NOTIFY_URL?: string;
}

export interface SendEventResponse {
  event_id: string;
}

export interface MessagesResponse {
  start: string;
  end: string;
  chunk: SyncedEvent[];
  state?: SyncedEvent[];
}

// ============================================================================
// 2. Matrix API Error Interfaces
// ============================================================================

export type MatrixErrorCode =
  | "M_FORBIDDEN"
  | "M_UNKNOWN_TOKEN"
  | "M_MISSING_TOKEN"
  | "M_BAD_JSON"
  | "M_NOT_JSON"
  | "M_NOT_FOUND"
  | "M_LIMIT_EXCEEDED"
  | "M_USER_IN_USE"
  | "M_INVALID_USERNAME"
  | "M_INVALID_PASSWORD"
  | "M_ROOM_IN_USE"
  | "M_BAD_PAGINATION"
  | "M_THREEPID_IN_USE"
  | "M_THREEPID_NOT_FOUND"
  | "M_THREEPID_AUTH_FAILED"
  | "M_THREEPID_DENIED"
  | "M_SERVER_NOT_TRUSTED"
  | "M_UNSUPPORTED_ROOM_VERSION"
  | "M_INCOMPATIBLE_ROOM_VERSION"
  | "M_BAD_STATE"
  | "M_GUEST_ACCESS_FORBIDDEN"
  | "M_CAPTCHA_NEEDED"
  | "M_CAPTCHA_INVALID"
  | "M_MISSING_PARAM"
  | "M_INVALID_PARAM"
  | "M_TOO_LARGE"
  | "M_EXCLUSIVE"
  | "M_CANNOT_LEAVE_SERVER_NOTICE_ROOM"
  | "M_UNKNOWN";

export interface MatrixErrorResponse {
  errcode: MatrixErrorCode | string;
  error: string;
  [key: string]: unknown;
}

export interface MatrixRateLimitErrorResponse extends MatrixErrorResponse {
  errcode: "M_LIMIT_EXCEEDED";
  retry_after_ms: number;
}

export interface MatrixUnknownTokenErrorResponse extends MatrixErrorResponse {
  errcode: "M_UNKNOWN_TOKEN";
  soft_logout?: boolean;
}

// ============================================================================
// 3. User Session & Authentication Types
// ============================================================================

export interface SessionInfo {
  userId: string;
  deviceId: string;
}

export interface UserSession {
  userId: string;
  deviceId: string;
  createdAt?: number;
  token?: string;
}

export interface AuthContext {
  userId: string;
  deviceId: string;
  token: string;
}

export interface WithUser {
  user_id: string;
  device_id?: string;
}

export interface UserRow {
  user_id: string;
  username: string;
  password_hash: string;
  salt: string;
  displayname: string | null;
  avatar_url?: string | null;
  created_at: number;
}

export interface SessionRow {
  token: string;
  user_id: string;
  device_id: string;
  created_at: number;
  last_seen_at?: number;
}

export interface RegisterResponse {
  user_id: string;
  access_token: string;
  home_server: string;
  device_id: string;
}

export interface LoginResponse {
  user_id: string;
  access_token: string;
  home_server: string;
  device_id: string;
  well_known?: {
    "m.homeserver": {
      base_url: string;
    };
  };
}

export interface WhoamiResponse {
  user_id: string;
  device_id?: string;
}

// ============================================================================
// 4. Room, Event & Storage Models
// ============================================================================

export type MembershipType = "join" | "invite" | "leave" | "ban" | "knock";

export interface RoomMember {
  user_id: string;
  membership: MembershipType | string;
  displayname?: string | null;
  avatar_url?: string | null;
}

export interface RoomRow {
  room_id: string;
  name: string | null;
  creator: string;
  created_at: number;
  is_direct?: number;
}

export interface RoomAliasRow {
  alias: string;
  room_id: string;
  creator: string;
  created_at: number;
}

export interface StoredEvent {
  seq: number;
  event_id: string;
  room_id: string;
  sender: string;
  type: string;
  state_key: string | null;
  content: Record<string, unknown>;
  origin_server_ts: number;
  prev_seq: number | null;
}

export interface SyncedEvent {
  event_id: string;
  type: string;
  sender: string;
  room_id?: string;
  content: Record<string, unknown>;
  state_key?: string;
  origin_server_ts: number;
  unsigned?: Record<string, unknown>;
  redacts?: string;
}

export interface InsertEventInput {
  event_id?: string;
  room_id: string;
  sender: string;
  type: string;
  state_key?: string | null;
  content: Record<string, unknown>;
}

export interface SeqEvent {
  seq: number;
  event: SyncedEvent;
}

export interface PublicRoomRow {
  room_id: string;
  name: string | null;
  num_joined_members: number;
}

// ============================================================================
// 5. Matrix Sync & Discovery Types
// ============================================================================

export interface JoinedRoomSync {
  summary?: Record<string, unknown>;
  state?: {
    events: SyncedEvent[];
  };
  timeline?: {
    events: SyncedEvent[];
    prev_batch?: string;
    limited?: boolean;
  };
  ephemeral?: {
    events: SyncedEvent[];
  };
  account_data?: {
    events: SyncedEvent[];
  };
  unread_notifications?: {
    notification_count: number;
    highlight_count: number;
  };
}

export interface InvitedRoomSync {
  invite_state: {
    events: SyncedEvent[];
  };
}

export interface LeftRoomSync {
  state?: {
    events: SyncedEvent[];
  };
  timeline?: {
    events: SyncedEvent[];
    prev_batch?: string;
    limited?: boolean;
  };
}

export interface SyncResponse {
  next_batch: string;
  rooms?: {
    join?: Record<string, JoinedRoomSync>;
    invite?: Record<string, InvitedRoomSync>;
    leave?: Record<string, LeftRoomSync>;
  };
  presence?: {
    events: SyncedEvent[];
  };
  account_data?: {
    events: SyncedEvent[];
  };
  to_device?: {
    events: SyncedEvent[];
  };
  device_lists?: {
    changed?: string[];
    left?: string[];
  };
}

export interface WellKnownClientResponse {
  "m.homeserver": {
    base_url: string;
  };
  "org.matrix.msc3575.proxy"?: {
    url: string;
  };
}

export interface WellKnownServerResponse {
  "m.server": string;
}

export interface VersionsResponse {
  versions: string[];
  unstable_features?: Record<string, boolean>;
}

export interface CapabilitiesResponse {
  capabilities: {
    "m.room_versions"?: {
      default: string;
      available: Record<string, string>;
    };
    "m.change_password"?: { enabled: boolean };
    "m.set_displayname"?: { enabled: boolean };
    "m.set_avatar_url"?: { enabled: boolean };
    "m.3pid_changes"?: { enabled: boolean };
    [key: string]: unknown;
  };
}

export interface TurnServerResponse {
  username: string;
  password: string;
  ttl: number;
  uris: string[];
}

// ============================================================================
// 6. Route Handler Signature
// ============================================================================

export type Handler = (
  req: Request,
  params: Record<string, string>,
  session: AuthContext | null,
  env: Env,
  ctx: ExecutionContext
) => Promise<Response>;

// ============================================================================
// 7. Milestone 3: Room Lifecycle, Directory, Aliases & Hierarchy Types
// ============================================================================

export interface InitialStateEvent {
  type: string;
  state_key?: string;
  content: Record<string, unknown>;
}

export interface CreateRoomRequest {
  visibility?: "public" | "private";
  room_alias_name?: string;
  name?: string;
  topic?: string;
  invite?: string[];
  room_version?: string;
  creation_content?: Record<string, unknown>;
  initial_state?: InitialStateEvent[];
  preset?: "private_chat" | "trusted_private_chat" | "public_chat";
  is_direct?: boolean;
  power_level_content_override?: Record<string, unknown>;
}

export interface CreateRoomResponse {
  room_id: string;
  room_alias?: string;
}

export interface JoinRoomResponse {
  room_id: string;
}

export interface InviteRequest {
  user_id: string;
  reason?: string;
}

export interface JoinedMemberProfile {
  display_name: string | null;
  avatar_url: string | null;
}

export interface JoinedMembersResponse {
  joined: Record<string, JoinedMemberProfile>;
}

export interface RoomDirectoryResponse {
  room_id: string;
  servers: string[];
}

export interface RoomAliasesResponse {
  aliases: string[];
}

export interface PublicRoomsChunk {
  room_id: string;
  name?: string | null;
  topic?: string | null;
  avatar_url?: string | null;
  canonical_alias?: string | null;
  aliases?: string[];
  num_joined_members: number;
  world_readable: boolean;
  guest_can_join: boolean;
  join_rule?: string;
  room_type?: string | null;
}

export interface PublicRoomsResponse {
  chunk: PublicRoomsChunk[];
  total_room_count_estimate: number;
  next_batch?: string;
  prev_batch?: string;
}

export interface HierarchyRoom {
  room_id: string;
  name?: string | null;
  topic?: string | null;
  avatar_url?: string | null;
  canonical_alias?: string | null;
  num_joined_members: number;
  world_readable: boolean;
  guest_can_join: boolean;
  room_type?: string | null;
  children_state: SyncedEvent[];
}

export interface HierarchyResponse {
  rooms: HierarchyRoom[];
  next_batch?: string;
}

export interface PowerLevelsContent {
  ban?: number;
  kick?: number;
  redact?: number;
  invite?: number;
  state_default?: number;
  events_default?: number;
  users_default?: number;
  users?: Record<string, number>;
  events?: Record<string, number>;
  notifications?: Record<string, number>;
}
