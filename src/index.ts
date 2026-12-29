/**
 * chat-cf-v2: Main Cloudflare Worker Entry Point (src/index.ts)
 * Routing, Global CORS Middleware, Error Handling & DO Exports
 */

import type { AuthContext, Env, Handler } from "./types";
import {
  accountDataGet,
  accountDataPut,
  capabilities,
  createRoomHandler,
  directoryRoomDelete,
  directoryRoomGet,
  directoryRoomPut,
  err,
  joinRoomIdOrAliasHandler,
  json,
  login,
  loginFlows,
  logout,
  logoutAll,
  mediaConfig,
  mediaDownload,
  mediaThumbnail,
  mediaUpload,
  profileAvatarUrlGet,
  profileAvatarUrlPut,
  profileDisplaynameGet,
  profileDisplaynamePut,
  profileGet,
  publicRoomsGet,
  publicRoomsPost,
  register,
  registerAvailable,
  roomAccountDataGet,
  roomAccountDataPut,
  roomAliasesGet,
  roomBan,
  roomForget,
  roomGetEventHandler,
  roomHierarchyGet,
  roomInviteHandler,
  roomJoinedMembersHandler,
  roomJoinHandler,
  roomKick,
  roomLeaveHandler,
  roomMessagesHandler,
  roomRedact,
  roomSendEventHandler,
  roomStateEventGet,
  roomStateGet,
  roomStatePut,
  roomTypingPut,
  roomUnban,
  syncHandler,
  turnServerHandler,
  versions,
  wellKnownClient,
  wellKnownServer,
  whoami,
} from "./matrix";
import { resolveSession } from "./store";
import { UserSyncDO } from "./sync_do";

// Export Durable Object class to satisfy wrangler.jsonc bindings
export { UserSyncDO };

export interface Route {
  method: string;
  segments: string[];
  handler: Handler;
  pub: boolean;
}

export const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, X-Requested-With, Origin",
  "Access-Control-Expose-Headers": "Content-Type, Content-Length, Content-Disposition",
  "Access-Control-Max-Age": "86400",
};

/**
 * Universal CORS Injector:
 * Creates a new Response with cloned headers to prevent immutable header mutation errors.
 */
export function withCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [key, value] of Object.entries(CORS_HEADERS)) {
    headers.set(key, value);
  }
  const body = res.status === 204 || res.status === 304 ? null : res.body;
  return new Response(body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  });
}

/**
 * Route Registry
 * M1 Discovery endpoints and subsequent milestone endpoints are registered here.
 */
export const routes: Route[] = [
  // Discovery & Well-Known (M1)
  { method: "GET", segments: [".well-known", "matrix", "client"], handler: wellKnownClient, pub: true },
  { method: "GET", segments: [".well-known", "matrix", "server"], handler: wellKnownServer, pub: true },
  { method: "GET", segments: ["_matrix", "client", "versions"], handler: versions, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "capabilities"], handler: capabilities, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "capabilities"], handler: capabilities, pub: true },

  // Authentication & Sessions (M2)
  { method: "GET", segments: ["_matrix", "client", "{ver}", "login"], handler: loginFlows, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "login"], handler: loginFlows, pub: true },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "login"], handler: login, pub: true },
  { method: "POST", segments: ["_matrix", "client", "v3", "login"], handler: login, pub: true },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "register"], handler: register, pub: true },
  { method: "POST", segments: ["_matrix", "client", "v3", "register"], handler: register, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "register", "available"], handler: registerAvailable, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "register", "available"], handler: registerAvailable, pub: true },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "logout"], handler: logout, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "logout"], handler: logout, pub: false },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "logout", "all"], handler: logoutAll, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "logout", "all"], handler: logoutAll, pub: false },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "account", "whoami"], handler: whoami, pub: false },
  { method: "GET", segments: ["_matrix", "client", "v3", "account", "whoami"], handler: whoami, pub: false },

  // Profiles (M2)
  { method: "GET", segments: ["_matrix", "client", "{ver}", "profile", "{userId}"], handler: profileGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "profile", "{userId}"], handler: profileGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "profile", "{userId}", "displayname"], handler: profileDisplaynameGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "profile", "{userId}", "displayname"], handler: profileDisplaynameGet, pub: true },
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "profile", "{userId}", "displayname"], handler: profileDisplaynamePut, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "profile", "{userId}", "displayname"], handler: profileDisplaynamePut, pub: false },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "profile", "{userId}", "avatar_url"], handler: profileAvatarUrlGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "profile", "{userId}", "avatar_url"], handler: profileAvatarUrlGet, pub: true },
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "profile", "{userId}", "avatar_url"], handler: profileAvatarUrlPut, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "profile", "{userId}", "avatar_url"], handler: profileAvatarUrlPut, pub: false },

  // Account Data (M2)
  { method: "GET", segments: ["_matrix", "client", "{ver}", "user", "{userId}", "account_data", "{type}"], handler: accountDataGet, pub: false },
  { method: "GET", segments: ["_matrix", "client", "v3", "user", "{userId}", "account_data", "{type}"], handler: accountDataGet, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "user", "{userId}", "account_data", "{type}"], handler: accountDataPut, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "user", "{userId}", "account_data", "{type}"], handler: accountDataPut, pub: false },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "user", "{userId}", "rooms", "{roomId}", "account_data", "{type}"], handler: roomAccountDataGet, pub: false },
  { method: "GET", segments: ["_matrix", "client", "v3", "user", "{userId}", "rooms", "{roomId}", "account_data", "{type}"], handler: roomAccountDataGet, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "user", "{userId}", "rooms", "{roomId}", "account_data", "{type}"], handler: roomAccountDataPut, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "user", "{userId}", "rooms", "{roomId}", "account_data", "{type}"], handler: roomAccountDataPut, pub: false },

  // ============================================================================
  // Room Lifecycle (M3)
  // ============================================================================
  { method: "POST", segments: ["_matrix", "client", "{ver}", "createRoom"], handler: createRoomHandler, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "createRoom"], handler: createRoomHandler, pub: false },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "join"], handler: roomJoinHandler, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "join"], handler: roomJoinHandler, pub: false },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "join", "{roomIdOrAlias}"], handler: joinRoomIdOrAliasHandler, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "join", "{roomIdOrAlias}"], handler: joinRoomIdOrAliasHandler, pub: false },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "leave"], handler: roomLeaveHandler, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "leave"], handler: roomLeaveHandler, pub: false },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "invite"], handler: roomInviteHandler, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "invite"], handler: roomInviteHandler, pub: false },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "joined_members"], handler: roomJoinedMembersHandler, pub: false },
  { method: "GET", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "joined_members"], handler: roomJoinedMembersHandler, pub: false },

  // ============================================================================
  // Room Directory & Aliases (M3)
  // ============================================================================
  { method: "GET", segments: ["_matrix", "client", "{ver}", "directory", "room", "{roomAlias}"], handler: directoryRoomGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "directory", "room", "{roomAlias}"], handler: directoryRoomGet, pub: true },
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "directory", "room", "{roomAlias}"], handler: directoryRoomPut, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "directory", "room", "{roomAlias}"], handler: directoryRoomPut, pub: false },
  { method: "DELETE", segments: ["_matrix", "client", "{ver}", "directory", "room", "{roomAlias}"], handler: directoryRoomDelete, pub: false },
  { method: "DELETE", segments: ["_matrix", "client", "v3", "directory", "room", "{roomAlias}"], handler: directoryRoomDelete, pub: false },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "aliases"], handler: roomAliasesGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "aliases"], handler: roomAliasesGet, pub: true },

  // ============================================================================
  // Public Rooms Directory (M3)
  // ============================================================================
  { method: "GET", segments: ["_matrix", "client", "{ver}", "publicRooms"], handler: publicRoomsGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "publicRooms"], handler: publicRoomsGet, pub: true },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "publicRooms"], handler: publicRoomsPost, pub: true },
  { method: "POST", segments: ["_matrix", "client", "v3", "publicRooms"], handler: publicRoomsPost, pub: true },

  // ============================================================================
  // Room Hierarchy / Spaces (M3)
  // ============================================================================
  { method: "GET", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "hierarchy"], handler: roomHierarchyGet, pub: false },
  { method: "GET", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "hierarchy"], handler: roomHierarchyGet, pub: false },

  // ============================================================================
  // Room State & Redaction (M3)
  // ============================================================================
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "state", "{type}", "{stateKey}"], handler: roomStatePut, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "state", "{type}", "{stateKey}"], handler: roomStatePut, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "state", "{type}"], handler: roomStatePut, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "state", "{type}"], handler: roomStatePut, pub: false },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "state"], handler: roomStateGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "state"], handler: roomStateGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "state", "{type}", "{stateKey}"], handler: roomStateEventGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "state", "{type}", "{stateKey}"], handler: roomStateEventGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "state", "{type}"], handler: roomStateEventGet, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "state", "{type}"], handler: roomStateEventGet, pub: true },

  // Redaction (M3)
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "redact", "{eventId}", "{txnId}"], handler: roomRedact, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "redact", "{eventId}", "{txnId}"], handler: roomRedact, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "redact", "{eventId}"], handler: roomRedact, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "redact", "{eventId}"], handler: roomRedact, pub: false },

  // Moderation (M3)
  { method: "POST", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "kick"], handler: roomKick, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "kick"], handler: roomKick, pub: false },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "ban"], handler: roomBan, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "ban"], handler: roomBan, pub: false },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "unban"], handler: roomUnban, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "unban"], handler: roomUnban, pub: false },
  { method: "POST", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "forget"], handler: roomForget, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "forget"], handler: roomForget, pub: false },

  // ============================================================================
  // Event Sending & Idempotency (M4)
  // ============================================================================
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "send", "{eventType}", "{txnId}"], handler: roomSendEventHandler, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "send", "{eventType}", "{txnId}"], handler: roomSendEventHandler, pub: false },

  // ============================================================================
  // Timeline Pagination & Single Event (M4)
  // ============================================================================
  { method: "GET", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "messages"], handler: roomMessagesHandler, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "messages"], handler: roomMessagesHandler, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "event", "{eventId}"], handler: roomGetEventHandler, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "event", "{eventId}"], handler: roomGetEventHandler, pub: true },

  // ============================================================================
  // Sync & Real-Time Engine (M4)
  // ============================================================================
  { method: "GET", segments: ["_matrix", "client", "{ver}", "sync"], handler: syncHandler, pub: false },
  { method: "GET", segments: ["_matrix", "client", "v3", "sync"], handler: syncHandler, pub: false },

  // ============================================================================
  // Ephemeral Typing Indicators (M4)
  // ============================================================================
  { method: "PUT", segments: ["_matrix", "client", "{ver}", "rooms", "{roomId}", "typing", "{userId}"], handler: roomTypingPut, pub: false },
  { method: "PUT", segments: ["_matrix", "client", "v3", "rooms", "{roomId}", "typing", "{userId}"], handler: roomTypingPut, pub: false },

  // ============================================================================
  // Media Repository (M5)
  // ============================================================================
  { method: "GET", segments: ["_matrix", "client", "{ver}", "media", "config"], handler: mediaConfig, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "media", "config"], handler: mediaConfig, pub: true },
  { method: "GET", segments: ["_matrix", "media", "{ver}", "config"], handler: mediaConfig, pub: true },
  { method: "GET", segments: ["_matrix", "media", "v3", "config"], handler: mediaConfig, pub: true },
  { method: "GET", segments: ["_matrix", "media", "r0", "config"], handler: mediaConfig, pub: true },

  { method: "POST", segments: ["_matrix", "client", "{ver}", "media", "upload"], handler: mediaUpload, pub: false },
  { method: "POST", segments: ["_matrix", "client", "v3", "media", "upload"], handler: mediaUpload, pub: false },
  { method: "POST", segments: ["_matrix", "media", "{ver}", "upload"], handler: mediaUpload, pub: false },
  { method: "POST", segments: ["_matrix", "media", "v3", "upload"], handler: mediaUpload, pub: false },
  { method: "POST", segments: ["_matrix", "media", "r0", "upload"], handler: mediaUpload, pub: false },

  { method: "GET", segments: ["_matrix", "media", "{ver}", "download", "{serverName}", "{mediaId}"], handler: mediaDownload, pub: true },
  { method: "GET", segments: ["_matrix", "media", "v3", "download", "{serverName}", "{mediaId}"], handler: mediaDownload, pub: true },
  { method: "GET", segments: ["_matrix", "media", "r0", "download", "{serverName}", "{mediaId}"], handler: mediaDownload, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "media", "download", "{serverName}", "{mediaId}"], handler: mediaDownload, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "media", "download", "{serverName}", "{mediaId}"], handler: mediaDownload, pub: true },

  { method: "GET", segments: ["_matrix", "media", "{ver}", "download", "{serverName}", "{mediaId}", "{filename}"], handler: mediaDownload, pub: true },
  { method: "GET", segments: ["_matrix", "media", "v3", "download", "{serverName}", "{mediaId}", "{filename}"], handler: mediaDownload, pub: true },
  { method: "GET", segments: ["_matrix", "media", "r0", "download", "{serverName}", "{mediaId}", "{filename}"], handler: mediaDownload, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "media", "download", "{serverName}", "{mediaId}", "{filename}"], handler: mediaDownload, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "media", "download", "{serverName}", "{mediaId}", "{filename}"], handler: mediaDownload, pub: true },

  { method: "GET", segments: ["_matrix", "media", "{ver}", "thumbnail", "{serverName}", "{mediaId}"], handler: mediaThumbnail, pub: true },
  { method: "GET", segments: ["_matrix", "media", "v3", "thumbnail", "{serverName}", "{mediaId}"], handler: mediaThumbnail, pub: true },
  { method: "GET", segments: ["_matrix", "media", "r0", "thumbnail", "{serverName}", "{mediaId}"], handler: mediaThumbnail, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "media", "thumbnail", "{serverName}", "{mediaId}"], handler: mediaThumbnail, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "media", "thumbnail", "{serverName}", "{mediaId}"], handler: mediaThumbnail, pub: true },

  { method: "GET", segments: ["_matrix", "media", "{ver}", "thumbnail", "{serverName}", "{mediaId}", "{filename}"], handler: mediaThumbnail, pub: true },
  { method: "GET", segments: ["_matrix", "media", "v3", "thumbnail", "{serverName}", "{mediaId}", "{filename}"], handler: mediaThumbnail, pub: true },
  { method: "GET", segments: ["_matrix", "media", "r0", "thumbnail", "{serverName}", "{mediaId}", "{filename}"], handler: mediaThumbnail, pub: true },
  { method: "GET", segments: ["_matrix", "client", "{ver}", "media", "thumbnail", "{serverName}", "{mediaId}", "{filename}"], handler: mediaThumbnail, pub: true },
  { method: "GET", segments: ["_matrix", "client", "v3", "media", "thumbnail", "{serverName}", "{mediaId}", "{filename}"], handler: mediaThumbnail, pub: true },

  // ============================================================================
  // VoIP & WebRTC Calling (M5)
  // ============================================================================
  { method: "GET", segments: ["_matrix", "client", "{ver}", "voip", "turnServer"], handler: turnServerHandler, pub: false },
  { method: "GET", segments: ["_matrix", "client", "v3", "voip", "turnServer"], handler: turnServerHandler, pub: false },
];

/**
 * Match incoming request against routes table with version wildcard {ver}
 * and dynamic parameter extraction.
 */
export function matchRoute(req: Request): { route: Route; params: Record<string, string> } | null {
  const url = new URL(req.url);
  const parts = url.pathname
    .split("/")
    .filter(Boolean)
    .map((s) => {
      try {
        return decodeURIComponent(s);
      } catch {
        return s;
      }
    });

  for (const route of routes) {
    if (route.method !== req.method) continue;
    if (route.segments.length !== parts.length) continue;

    const params: Record<string, string> = {};
    let ok = true;

    for (let i = 0; i < parts.length; i++) {
      const seg = route.segments[i];
      if (seg === "{ver}") {
        // Matches standard Matrix client versions (v3, r0, v1, unstable, v1.1-v1.11)
        params.ver = parts[i];
      } else if (seg.startsWith("{") && seg.endsWith("}")) {
        params[seg.slice(1, -1)] = parts[i];
      } else if (seg !== parts[i]) {
        ok = false;
        break;
      }
    }

    if (ok) return { route, params };
  }

  return null;
}

/**
 * Session token extractor (supports Bearer token in Authorization header and ?access_token= query param)
 */
export async function resolveAuth(req: Request, env: Env): Promise<AuthContext | null> {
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

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    // 1. Global CORS preflight handler (responds with 204 No Content)
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: CORS_HEADERS,
      });
    }

    const url = new URL(request.url);

    // Root landing / health ping
    if (request.method === "GET" && url.pathname === "/") {
      return withCors(
        json({
          status: "ok",
          service: "chat-cf-v2",
          server: env.SERVER_NAME || url.host,
        })
      );
    }

    // 2. Route matching
    const matched = matchRoute(request);
    if (!matched) {
      return withCors(err(404, "M_NOT_FOUND", "Unrecognized request"));
    }

    const { route, params } = matched;

    // 3. Authentication enforcement
    let session: AuthContext | null = null;
    if (!route.pub) {
      session = await resolveAuth(request, env);
      if (!session) {
        return withCors(err(401, "M_UNKNOWN_TOKEN", "Missing or invalid access token"));
      }
    }

    // 4. Handler execution with top-level error boundary
    try {
      const response = await route.handler(request, params, session, env, ctx);
      return withCors(response);
    } catch (e) {
      if (e instanceof URIError) {
        return withCors(err(400, "M_UNKNOWN", "Malformed URL encoding: " + e.message));
      }
      const msg = e instanceof Error ? e.message : String(e);
      return withCors(err(500, "M_UNKNOWN", msg));
    }
  },
} satisfies ExportedHandler<Env>;
