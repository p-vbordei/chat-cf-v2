/**
 * chat-cf-v2 Milestone 3 Adversarial Challenge Test Harness
 * 
 * Target: Room Management, Lifecycle, Presets, Joins, Aliases, Directory, Public Rooms, m.direct
 * Standard: Adversarial Boundary & Stress Testing (Matrix Client-Server API v1.9 / v1.11)
 * 
 * Dimensions Tested:
 *   1. Presets and Join Rules Boundary (private_chat, trusted_private_chat, public_chat, visibility, bans, power levels)
 *   2. Non-existent Room and Target Verification (rooms, aliases, state, leave, invite, moderation)
 *   3. Room Alias Exclusivity, Conflicts, and Deletion Lifecycle (409 M_EXCLUSIVE, 400 M_ROOM_IN_USE, permissions)
 *   4. Directory Lookup Verification (404 on non-existent alias, malformed alias 400, alias list)
 *   5. Public Rooms Directory (filtering by generic_search_term across name, topic, alias; private room isolation; dynamic member counts)
 *   6. Direct Chat Creation & m.direct in KV Account Data (initial state, accumulation, multi-user, non-direct isolation, cross-user forbidden)
 *   7. High-Concurrency Stress & Race Conditions (10 parallel alias claims -> exactly 1 winner 200, 9 losers 409, 0 500s; 15 concurrent joins)
 * 
 * CLI Usage:
 *   node --experimental-strip-types scripts/adversarial-m3.ts
 *   node --experimental-strip-types scripts/adversarial-m3.ts --verbose
 *   node --experimental-strip-types scripts/adversarial-m3.ts --skip-server
 */

import { spawn, type ChildProcess } from "node:child_process";
import process from "node:process";

// ---------------------------------------------------------------------------
// Configuration & CLI Arguments
// ---------------------------------------------------------------------------
const args = process.argv.slice(2);
const getArg = (flag: string): string | null => {
  const match = args.find((a) => a.startsWith(`${flag}=`));
  if (match) return match.split("=")[1];
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) return args[idx + 1];
  return null;
};
const hasFlag = (flag: string): boolean => args.includes(flag);

const TEST_URL = process.env.TEST_URL || getArg("--url") || "http://127.0.0.1:8788";
const SKIP_SERVER = hasFlag("--skip-server") || Boolean(process.env.SKIP_SERVER);
const VERBOSE = hasFlag("--verbose") || Boolean(process.env.VERBOSE);

const parsedUrl = new URL(TEST_URL);
const SERVER_HOST = parsedUrl.hostname;
const SERVER_PORT = parseInt(parsedUrl.port || "8788", 10);
const SERVER_DOMAIN = `${SERVER_HOST}:${SERVER_PORT}`;

let serverProcess: ChildProcess | null = null;
let totalExecuted = 0;
let totalPassed = 0;
let totalFailed = 0;

export interface TestCaseResult {
  category: string;
  name: string;
  passed: boolean;
  details?: string;
  durationMs?: number;
  rawResponse?: {
    status: number;
    body: any;
  };
}

const testCaseResults: TestCaseResult[] = [];

function recordResult(
  category: string,
  name: string,
  condition: boolean,
  details?: string,
  rawResponse?: { status: number; body: any },
  durationMs?: number
) {
  totalExecuted++;
  const result: TestCaseResult = { category, name, passed: condition, details, rawResponse, durationMs };
  testCaseResults.push(result);
  if (condition) {
    totalPassed++;
    if (VERBOSE) {
      console.log(`  ✅ [PASS] [${category}] ${name}${durationMs !== undefined ? ` (${durationMs}ms)` : ""}`);
    } else {
      process.stdout.write(".");
    }
  } else {
    totalFailed++;
    console.error(`\n  ❌ [FAIL] [${category}] ${name}`);
    if (details) console.error(`     Reason: ${details}`);
    if (rawResponse) console.error(`     Raw: ${rawResponse.status} ${JSON.stringify(rawResponse.body)}`);
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// ---------------------------------------------------------------------------
// HTTP API Client Wrapper
// ---------------------------------------------------------------------------
interface ApiResponse {
  status: number;
  headers: Headers;
  text: string;
  json: any;
  durationMs: number;
}

async function req(path: string, options: RequestInit = {}): Promise<ApiResponse> {
  const url = path.startsWith("http") ? path : `${TEST_URL}${path}`;
  const t0 = performance.now();
  try {
    const res = await fetch(url, options);
    const durationMs = Math.round(performance.now() - t0);
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {}
    return { status: res.status, headers: res.headers, text, json, durationMs };
  } catch (err: any) {
    const durationMs = Math.round(performance.now() - t0);
    return {
      status: 0,
      headers: new Headers(),
      text: err.message || String(err),
      json: null,
      durationMs,
    };
  }
}

// ---------------------------------------------------------------------------
// Server Lifecycle Management
// ---------------------------------------------------------------------------
async function isServerHealthy(): Promise<boolean> {
  try {
    const res = await fetch(`${TEST_URL}/_matrix/client/versions`, {
      signal: AbortSignal.timeout(1500),
    });
    return res.status === 200;
  } catch {
    return false;
  }
}

async function startServerIfNeeded(): Promise<void> {
  if (SKIP_SERVER) {
    console.log(`[Lifecycle] --skip-server specified. Using server at ${TEST_URL}`);
    return;
  }

  if (await isServerHealthy()) {
    console.log(`[Lifecycle] Server is already active and healthy at ${TEST_URL}`);
    return;
  }

  console.log(`[Lifecycle] Spawning local server on ${TEST_URL}...`);

  try {
    console.log("[Lifecycle] Applying local migrations if needed...");
    const mig = spawn("npx", ["wrangler", "d1", "migrations", "apply", "chat_db", "--local"], {
      stdio: "pipe",
      shell: true,
    });
    await new Promise<void>((resolve) => {
      mig.on("close", () => resolve());
      mig.on("error", () => resolve());
    });
  } catch {}

  serverProcess = spawn(
    "npx",
    [
      "wrangler",
      "dev",
      "--port",
      String(SERVER_PORT),
      "--ip",
      SERVER_HOST,
      "--var",
      "ALLOW_OPEN_REGISTRATION:true",
      "--var",
      `SERVER_NAME:localhost:${SERVER_PORT}`,
    ],
    {
      stdio: "pipe",
      shell: true,
      detached: false,
    }
  );

  serverProcess.stdout?.on("data", (chunk) => {
    if (VERBOSE) process.stdout.write(chunk.toString());
  });
  serverProcess.stderr?.on("data", (chunk) => {
    if (VERBOSE) process.stderr.write(chunk.toString());
  });

  for (let i = 0; i < 40; i++) {
    await sleep(500);
    if (await isServerHealthy()) {
      console.log(`[Lifecycle] Server is healthy and responsive at ${TEST_URL}`);
      return;
    }
  }

  throw new Error(`Server failed to become healthy at ${TEST_URL} after 20s`);
}

function stopServer(): void {
  if (serverProcess) {
    console.log("[Lifecycle] Stopping spawned wrangler dev process...");
    serverProcess.kill("SIGINT");
    serverProcess = null;
  }
}

// ---------------------------------------------------------------------------
// Helpers: User Registration and Room Creation
// ---------------------------------------------------------------------------
interface TestUser {
  userId: string;
  token: string;
  username: string;
}

async function registerTestUser(prefix: string): Promise<TestUser> {
  const username = `${prefix}_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  const password = `Pass!${Math.random().toString(36).slice(2, 10)}123`;
  const res = await req("/_matrix/client/v3/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username,
      password,
      initial_device_display_name: `${prefix} Test Device`,
    }),
  });
  if (res.status !== 200 || !res.json?.access_token || !res.json?.user_id) {
    throw new Error(`Failed to register test user ${username}: status ${res.status} ${res.text}`);
  }
  return {
    userId: res.json.user_id,
    token: res.json.access_token,
    username,
  };
}

async function createRoom(user: TestUser, body: Record<string, any>): Promise<ApiResponse> {
  return req("/_matrix/client/v3/createRoom", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${user.token}`,
    },
    body: JSON.stringify(body),
  });
}

// ---------------------------------------------------------------------------
// Adversarial Test Suites
// ---------------------------------------------------------------------------

async function runAdversarialSuite() {
  const runId = `${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
  console.log(`\n================================================================================`);
  console.log(` chat-cf-v2 EMPIRICAL ADVERSARIAL CHALLENGE HARNESS: MILESTONE 3`);
  console.log(` Target: ${TEST_URL} | Run ID: ${runId}`);
  console.log(`================================================================================\n`);

  console.log(`[Provisioning] Registering core actor test accounts...`);
  const alice = await registerTestUser(`alice_adv_${runId}`);
  const bob = await registerTestUser(`bob_adv_${runId}`);
  const charlie = await registerTestUser(`charlie_adv_${runId}`);
  const eve = await registerTestUser(`eve_adv_${runId}`);
  console.log(`[Provisioning] Actors ready: Alice (${alice.userId}), Bob (${bob.userId}), Charlie (${charlie.userId}), Eve (${eve.userId})`);

  // ===========================================================================
  // DIMENSION 1: Presets & Join Rules Boundary
  // ===========================================================================
  console.log("\n--- [Dimension 1: Presets & Join Rules Boundary] ---");

  // 1.1 Private Chat Preset: Default invite-only join_rules
  {
    const createRes = await createRoom(alice, {
      preset: "private_chat",
      name: "Secret Alice HQ",
    });
    const roomId = createRes.json?.room_id;
    recordResult(
      "Presets & Join Rules",
      "Alice creates private_chat room",
      createRes.status === 200 && typeof roomId === "string" && roomId.startsWith("!"),
      `status: ${createRes.status}`,
      { status: createRes.status, body: createRes.json }
    );

    // 1.2 Uninvited user Eve joins via POST /rooms/{roomId}/join -> 403 M_FORBIDDEN
    const eveJoinRes1 = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(roomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Presets & Join Rules",
      "Uninvited user receives 403 M_FORBIDDEN on POST /rooms/{roomId}/join for invite-only room",
      eveJoinRes1.status === 403 && eveJoinRes1.json?.errcode === "M_FORBIDDEN",
      `Expected 403 M_FORBIDDEN, got ${eveJoinRes1.status} ${eveJoinRes1.json?.errcode}`,
      { status: eveJoinRes1.status, body: eveJoinRes1.json }
    );

    // 1.3 Uninvited user Eve joins via POST /join/{roomIdOrAlias} -> 403 M_FORBIDDEN
    const eveJoinRes2 = await req(`/_matrix/client/v3/join/${encodeURIComponent(roomId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Presets & Join Rules",
      "Uninvited user receives 403 M_FORBIDDEN on POST /join/{roomIdOrAlias} for invite-only room",
      eveJoinRes2.status === 403 && eveJoinRes2.json?.errcode === "M_FORBIDDEN",
      `Expected 403 M_FORBIDDEN, got ${eveJoinRes2.status} ${eveJoinRes2.json?.errcode}`,
      { status: eveJoinRes2.status, body: eveJoinRes2.json }
    );

    // 1.4 Alice invites Bob to private room
    const inviteBobRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(roomId)}/invite`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ user_id: bob.userId }),
    });
    recordResult(
      "Presets & Join Rules",
      "Alice invites Bob to private room",
      inviteBobRes.status === 200,
      `Expected 200, got ${inviteBobRes.status}`,
      { status: inviteBobRes.status, body: inviteBobRes.json }
    );

    // 1.5 Invited Bob joins private room successfully (200)
    const bobJoinRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(roomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Presets & Join Rules",
      "Invited Bob successfully joins private room (200)",
      bobJoinRes.status === 200 && bobJoinRes.json?.room_id === roomId,
      `Expected 200 { room_id: ${roomId} }, got ${bobJoinRes.status}`,
      { status: bobJoinRes.status, body: bobJoinRes.json }
    );

    // 1.6 Joined members reflects both Alice and Bob, excluding uninvited Eve
    const membersRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(roomId)}/joined_members`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    const joined = membersRes.json?.joined || {};
    recordResult(
      "Presets & Join Rules",
      "GET /joined_members reflects Alice and Bob, strictly excluding Eve",
      membersRes.status === 200 && joined[alice.userId] !== undefined && joined[bob.userId] !== undefined && joined[eve.userId] === undefined,
      `Joined: ${Object.keys(joined).join(", ")}`,
      { status: membersRes.status, body: membersRes.json }
    );

    // 1.7 Non-member Eve attempts to invite Charlie -> 403 M_FORBIDDEN
    const eveInviteRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(roomId)}/invite`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({ user_id: charlie.userId }),
    });
    recordResult(
      "Presets & Join Rules",
      "Non-member attempting to invite user receives 403 M_FORBIDDEN",
      eveInviteRes.status === 403 && eveInviteRes.json?.errcode === "M_FORBIDDEN",
      `status: ${eveInviteRes.status}`,
      { status: eveInviteRes.status, body: eveInviteRes.json }
    );

    // 1.8 Low-power member Bob (PL 0) attempts to invite Charlie -> 403 M_FORBIDDEN
    const bobInviteRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(roomId)}/invite`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({ user_id: charlie.userId }),
    });
    recordResult(
      "Presets & Join Rules",
      "Standard joined member without PL >= 50 receives 403 M_FORBIDDEN when inviting",
      bobInviteRes.status === 403 && bobInviteRes.json?.errcode === "M_FORBIDDEN",
      `status: ${bobInviteRes.status}`,
      { status: bobInviteRes.status, body: bobInviteRes.json }
    );
  }

  // 1.9 Trusted Private Chat Preset: Promotes invitees to power level 100
  {
    const createTrusted = await createRoom(alice, {
      preset: "trusted_private_chat",
      name: "Co-Founders Room",
      invite: [bob.userId],
    });
    const trustedRoomId = createTrusted.json?.room_id;
    recordResult(
      "Presets & Join Rules",
      "Alice creates trusted_private_chat with Bob invited",
      createTrusted.status === 200 && typeof trustedRoomId === "string",
      `status: ${createTrusted.status}`,
      { status: createTrusted.status, body: createTrusted.json }
    );

    // Uninvited Eve receives 403
    const eveTrustedJoin = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(trustedRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Presets & Join Rules",
      "Uninvited Eve receives 403 M_FORBIDDEN on trusted_private_chat",
      eveTrustedJoin.status === 403 && eveTrustedJoin.json?.errcode === "M_FORBIDDEN",
      `status: ${eveTrustedJoin.status}`
    );

    // Bob joins and verifies power level 100
    await req(`/_matrix/client/v3/rooms/${encodeURIComponent(trustedRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({}),
    });

    const plRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(trustedRoomId)}/state/m.room.power_levels/`,
      { headers: { Authorization: `Bearer ${alice.token}` } }
    );
    const plContent = plRes.json;
    recordResult(
      "Presets & Join Rules",
      "trusted_private_chat promotes invited Bob to power level 100",
      plRes.status === 200 && plContent?.users?.[bob.userId] === 100,
      `Bob PL: ${plContent?.users?.[bob.userId]}`,
      { status: plRes.status, body: plContent }
    );

    // Since Bob has PL 100, Bob CAN invite Charlie
    const bobInviteCharlie = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(trustedRoomId)}/invite`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({ user_id: charlie.userId }),
    });
    recordResult(
      "Presets & Join Rules",
      "Promoted Bob (PL 100) successfully invites Charlie (200)",
      bobInviteCharlie.status === 200,
      `status: ${bobInviteCharlie.status}`
    );
  }

  // 1.10 Public Chat Preset & Ban Lifecycle
  {
    const pubRoomAlias = `pub_test_${runId}`;
    const createPub = await createRoom(alice, {
      preset: "public_chat",
      name: "Open Community Lounge",
      room_alias_name: pubRoomAlias,
    });
    const pubRoomId = createPub.json?.room_id;
    recordResult(
      "Presets & Join Rules",
      "Alice creates public_chat preset room",
      createPub.status === 200 && typeof pubRoomId === "string",
      `status: ${createPub.status}`,
      { status: createPub.status, body: createPub.json }
    );

    // Uninvited Eve joins public_chat room freely (200)
    const evePubJoin = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(pubRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Presets & Join Rules",
      "Uninvited user Eve joins public_chat room with HTTP 200",
      evePubJoin.status === 200 && evePubJoin.json?.room_id === pubRoomId,
      `status: ${evePubJoin.status}`,
      { status: evePubJoin.status, body: evePubJoin.json }
    );

    // Alice bans Eve from public room
    const banEve = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(pubRoomId)}/ban`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ user_id: eve.userId, reason: "Spamming" }),
    });
    recordResult(
      "Presets & Join Rules",
      "Alice successfully bans Eve from public room",
      banEve.status === 200,
      `status: ${banEve.status}`
    );

    // Banned Eve attempts to join public room -> 403 M_FORBIDDEN
    const bannedEveJoin = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(pubRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Presets & Join Rules",
      "Banned user Eve receives 403 M_FORBIDDEN attempting to re-join public room",
      bannedEveJoin.status === 403 && bannedEveJoin.json?.errcode === "M_FORBIDDEN",
      `status: ${bannedEveJoin.status}`,
      { status: bannedEveJoin.status, body: bannedEveJoin.json }
    );

    // Banned Eve attempts to leave -> 403 M_FORBIDDEN
    const bannedEveLeave = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(pubRoomId)}/leave`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Presets & Join Rules",
      "Banned user Eve receives 403 M_FORBIDDEN attempting to leave",
      bannedEveLeave.status === 403 && bannedEveLeave.json?.errcode === "M_FORBIDDEN",
      `status: ${bannedEveLeave.status}`
    );

    // Alice unbans Eve
    const unbanEve = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(pubRoomId)}/unban`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ user_id: eve.userId }),
    });
    recordResult(
      "Presets & Join Rules",
      "Alice successfully unbans Eve",
      unbanEve.status === 200,
      `status: ${unbanEve.status}`
    );

    // Unbanned Eve can join public room again (200)
    const unbannedEveJoin = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(pubRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Presets & Join Rules",
      "Unbanned Eve successfully joins public room again (200)",
      unbannedEveJoin.status === 200,
      `status: ${unbannedEveJoin.status}`
    );
  }

  // ===========================================================================
  // DIMENSION 2: Non-Existent Room and Target Verification
  // ===========================================================================
  console.log("\n--- [Dimension 2: Non-Existent Room and Target Verification] ---");

  const bogusRoomId = `!nonexistent_${runId}:localhost:8788`;
  const bogusAlias = `#nonexistent_alias_${runId}:localhost:8788`;

  // 2.1 POST /rooms/{roomId}/join on non-existent room ID -> 404 M_NOT_FOUND
  {
    const res = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(bogusRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Non-Existent Target",
      "POST /rooms/{roomId}/join on non-existent room returns 404 M_NOT_FOUND",
      res.status === 404 && res.json?.errcode === "M_NOT_FOUND",
      `Expected 404 M_NOT_FOUND, got ${res.status} ${res.json?.errcode}`,
      { status: res.status, body: res.json }
    );
  }

  // 2.2 POST /join/{roomIdOrAlias} on non-existent room ID -> 404 M_NOT_FOUND
  {
    const res = await req(`/_matrix/client/v3/join/${encodeURIComponent(bogusRoomId)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Non-Existent Target",
      "POST /join/{roomIdOrAlias} with bogus room ID returns 404 M_NOT_FOUND",
      res.status === 404 && res.json?.errcode === "M_NOT_FOUND",
      `status: ${res.status}`,
      { status: res.status, body: res.json }
    );
  }

  // 2.3 POST /join/{roomIdOrAlias} on non-existent alias -> 404 M_NOT_FOUND
  {
    const res = await req(`/_matrix/client/v3/join/${encodeURIComponent(bogusAlias)}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Non-Existent Target",
      "POST /join/{roomIdOrAlias} with non-existent alias returns 404 M_NOT_FOUND",
      res.status === 404 && res.json?.errcode === "M_NOT_FOUND",
      `status: ${res.status}`,
      { status: res.status, body: res.json }
    );
  }

  // 2.4 Operations on non-existent rooms (leave, invite, kick, ban, state, joined_members)
  {
    const leaveRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(bogusRoomId)}/leave`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({}),
    });
    recordResult(
      "Non-Existent Target",
      "POST /rooms/{roomId}/leave on non-existent room returns 404 M_NOT_FOUND",
      leaveRes.status === 404 && leaveRes.json?.errcode === "M_NOT_FOUND",
      `status: ${leaveRes.status}`
    );

    const inviteRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(bogusRoomId)}/invite`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ user_id: bob.userId }),
    });
    recordResult(
      "Non-Existent Target",
      "POST /rooms/{roomId}/invite on non-existent room returns 404 M_NOT_FOUND",
      inviteRes.status === 404 && inviteRes.json?.errcode === "M_NOT_FOUND",
      `status: ${inviteRes.status}`
    );

    const membersRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(bogusRoomId)}/joined_members`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    recordResult(
      "Non-Existent Target",
      "GET /rooms/{roomId}/joined_members on non-existent room returns 404 M_NOT_FOUND",
      membersRes.status === 404 && membersRes.json?.errcode === "M_NOT_FOUND",
      `status: ${membersRes.status}`
    );

    const stateRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(bogusRoomId)}/state`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    recordResult(
      "Non-Existent Target",
      "GET /rooms/{roomId}/state on non-existent room returns 404 M_NOT_FOUND",
      stateRes.status === 404 && stateRes.json?.errcode === "M_NOT_FOUND",
      `status: ${stateRes.status}`
    );

    const singleStateRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(bogusRoomId)}/state/m.room.name/`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    recordResult(
      "Non-Existent Target",
      "GET /rooms/{roomId}/state/m.room.name/ on non-existent room returns 404 M_NOT_FOUND",
      singleStateRes.status === 404 && singleStateRes.json?.errcode === "M_NOT_FOUND",
      `status: ${singleStateRes.status}`
    );

    const hierarchyRes = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(bogusRoomId)}/hierarchy`, {
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    recordResult(
      "Non-Existent Target",
      "GET /rooms/{roomId}/hierarchy on non-existent room returns 404 M_NOT_FOUND",
      hierarchyRes.status === 404 && hierarchyRes.json?.errcode === "M_NOT_FOUND",
      `status: ${hierarchyRes.status}`
    );
  }

  // ===========================================================================
  // DIMENSION 3: Room Alias Exclusivity, Conflicts, and Deletion Lifecycle
  // ===========================================================================
  console.log("\n--- [Dimension 3: Room Alias Exclusivity, Conflicts, and Deletion Lifecycle] ---");

  {
    // Create Room A (Alice) and Room B (Bob)
    const roomARes = await createRoom(alice, { name: "Exclusive Room A" });
    const roomBRes = await createRoom(bob, { name: "Exclusive Room B" });
    const roomAId = roomARes.json?.room_id;
    const roomBId = roomBRes.json?.room_id;

    const testAlias = `#test_exclusive_${runId}:${SERVER_DOMAIN}`;

    // 3.1 Alice maps testAlias to Room A -> 200 {}
    const mapRes1 = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(testAlias)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ room_id: roomAId }),
    });
    recordResult(
      "Alias Exclusivity",
      "Alice maps new alias to Room A via PUT /directory/room/{alias} (200)",
      mapRes1.status === 200,
      `status: ${mapRes1.status}`,
      { status: mapRes1.status, body: mapRes1.json }
    );

    // 3.2 Duplicate alias creation on SAME room returns 409 M_EXCLUSIVE
    const dupSameRoomRes = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(testAlias)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ room_id: roomAId }),
    });
    recordResult(
      "Alias Exclusivity",
      "Creating duplicate alias on SAME room returns 409 M_EXCLUSIVE",
      dupSameRoomRes.status === 409 && dupSameRoomRes.json?.errcode === "M_EXCLUSIVE",
      `Expected 409 M_EXCLUSIVE, got ${dupSameRoomRes.status} ${dupSameRoomRes.json?.errcode}`,
      { status: dupSameRoomRes.status, body: dupSameRoomRes.json }
    );

    // 3.3 Duplicate alias creation on DIFFERENT room returns 409 M_EXCLUSIVE
    const dupDiffRoomRes = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(testAlias)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({ room_id: roomBId }),
    });
    recordResult(
      "Alias Exclusivity",
      "Creating duplicate alias on DIFFERENT room returns 409 M_EXCLUSIVE",
      dupDiffRoomRes.status === 409 && dupDiffRoomRes.json?.errcode === "M_EXCLUSIVE",
      `Expected 409 M_EXCLUSIVE, got ${dupDiffRoomRes.status} ${dupDiffRoomRes.json?.errcode}`,
      { status: dupDiffRoomRes.status, body: dupDiffRoomRes.json }
    );

    // 3.4 createRoom collision check: creating room with existing alias name returns 400 M_ROOM_IN_USE
    const collisionName = `test_exclusive_${runId}`;
    const collisionCreateRes = await createRoom(bob, {
      room_alias_name: collisionName,
      name: "Collision Room",
    });
    recordResult(
      "Alias Exclusivity",
      "createRoom with existing room_alias_name returns 400 M_ROOM_IN_USE",
      collisionCreateRes.status === 400 && collisionCreateRes.json?.errcode === "M_ROOM_IN_USE",
      `Expected 400 M_ROOM_IN_USE, got ${collisionCreateRes.status} ${collisionCreateRes.json?.errcode}`,
      { status: collisionCreateRes.status, body: collisionCreateRes.json }
    );

    // 3.5 Unauthorized alias deletion: Eve attempts to delete Alice's alias -> 403 M_FORBIDDEN
    const eveDeleteAlias = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(testAlias)}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${eve.token}` },
    });
    recordResult(
      "Alias Exclusivity",
      "Unauthorized user Eve deleting alias returns 403 M_FORBIDDEN",
      eveDeleteAlias.status === 403 && eveDeleteAlias.json?.errcode === "M_FORBIDDEN",
      `status: ${eveDeleteAlias.status}`,
      { status: eveDeleteAlias.status, body: eveDeleteAlias.json }
    );

    // 3.6 Authorized alias deletion: Alice deletes alias -> 200 {}
    const aliceDeleteAlias = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(testAlias)}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${alice.token}` },
    });
    recordResult(
      "Alias Exclusivity",
      "Authorized alias creator Alice deletes alias successfully (200)",
      aliceDeleteAlias.status === 200,
      `status: ${aliceDeleteAlias.status}`
    );

    // 3.7 Lookup of deleted alias returns 404 M_NOT_FOUND
    const lookupDeleted = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(testAlias)}`);
    recordResult(
      "Alias Exclusivity",
      "Directory lookup of deleted alias returns 404 M_NOT_FOUND",
      lookupDeleted.status === 404 && lookupDeleted.json?.errcode === "M_NOT_FOUND",
      `status: ${lookupDeleted.status}`
    );

    // 3.8 Re-creation after deletion succeeds (no longer conflicts)
    const reCreateAliasRes = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(testAlias)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({ room_id: roomBId }),
    });
    recordResult(
      "Alias Exclusivity",
      "Re-creation of alias for Room B succeeds after deletion (200)",
      reCreateAliasRes.status === 200,
      `status: ${reCreateAliasRes.status}`
    );

    // 3.9 Alias format validation: Reject missing '#' prefix
    const malformedAlias1 = `no_hash_prefix_${runId}:${SERVER_DOMAIN}`;
    const rejectMalformed1 = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(malformedAlias1)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ room_id: roomAId }),
    });
    recordResult(
      "Alias Exclusivity",
      "Reject alias without '#' prefix (400 M_INVALID_PARAM)",
      rejectMalformed1.status === 400 && rejectMalformed1.json?.errcode === "M_INVALID_PARAM",
      `status: ${rejectMalformed1.status}`
    );

    // 3.10 Alias format validation: Reject missing ':' domain
    const malformedAlias2 = `#no_domain_${runId}`;
    const rejectMalformed2 = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(malformedAlias2)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ room_id: roomAId }),
    });
    recordResult(
      "Alias Exclusivity",
      "Reject alias without ':' domain delimiter (400 M_INVALID_PARAM)",
      rejectMalformed2.status === 400 && rejectMalformed2.json?.errcode === "M_INVALID_PARAM",
      `status: ${rejectMalformed2.status}`
    );

    // 3.11 Alias remote domain rejection: Reject alias on remote server (e.g. matrix.org)
    const remoteAlias = `#remote_test_${runId}:matrix.org`;
    const rejectRemote = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(remoteAlias)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ room_id: roomAId }),
    });
    recordResult(
      "Alias Exclusivity",
      "Reject alias targeting foreign domain (400 M_INVALID_PARAM)",
      rejectRemote.status === 400 && rejectRemote.json?.errcode === "M_INVALID_PARAM",
      `status: ${rejectRemote.status}`
    );
  }

  // ===========================================================================
  // DIMENSION 4: Directory Lookup Verification
  // ===========================================================================
  console.log("\n--- [Dimension 4: Directory Lookup Verification] ---");

  {
    // 4.1 Lookup non-existent alias returns 404 M_NOT_FOUND
    const nonExistentAlias = `#totally_unregistered_alias_${runId}:${SERVER_DOMAIN}`;
    const lookupNonExistent = await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(nonExistentAlias)}`);
    recordResult(
      "Directory Lookup",
      "GET /directory/room/{alias} on non-existent alias returns 404 M_NOT_FOUND",
      lookupNonExistent.status === 404 && lookupNonExistent.json?.errcode === "M_NOT_FOUND",
      `Expected 404 M_NOT_FOUND, got ${lookupNonExistent.status} ${lookupNonExistent.json?.errcode}`,
      { status: lookupNonExistent.status, body: lookupNonExistent.json }
    );

    // 4.2 Malformed alias lookup returns 400 M_INVALID_PARAM
    const lookupMalformed = await req("/_matrix/client/v3/directory/room/invalid_format_alias");
    recordResult(
      "Directory Lookup",
      "GET /directory/room/{alias} with malformed alias format returns 400 M_INVALID_PARAM",
      lookupMalformed.status === 400 && lookupMalformed.json?.errcode === "M_INVALID_PARAM",
      `status: ${lookupMalformed.status}`
    );

    // 4.3 List room aliases for non-existent room returns 404 M_NOT_FOUND
    const listNonExistent = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(bogusRoomId)}/aliases`);
    recordResult(
      "Directory Lookup",
      "GET /rooms/{roomId}/aliases on non-existent room returns 404 M_NOT_FOUND",
      listNonExistent.status === 404 && listNonExistent.json?.errcode === "M_NOT_FOUND",
      `status: ${listNonExistent.status}`
    );

    // 4.4 List room aliases for room with no aliases returns { aliases: [] }
    const noAliasRoom = await createRoom(alice, { name: "Room Without Aliases" });
    const noAliasRoomId = noAliasRoom.json?.room_id;
    const listEmptyAliases = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(noAliasRoomId)}/aliases`);
    recordResult(
      "Directory Lookup",
      "GET /rooms/{roomId}/aliases returns empty array [] for room with zero aliases",
      listEmptyAliases.status === 200 && Array.isArray(listEmptyAliases.json?.aliases) && listEmptyAliases.json.aliases.length === 0,
      `aliases: ${JSON.stringify(listEmptyAliases.json?.aliases)}`
    );

    // 4.5 Register multiple aliases for a room and verify all are returned
    const alias1 = `#multi_alias_1_${runId}:${SERVER_DOMAIN}`;
    const alias2 = `#multi_alias_2_${runId}:${SERVER_DOMAIN}`;
    await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(alias1)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ room_id: noAliasRoomId }),
    });
    await req(`/_matrix/client/v3/directory/room/${encodeURIComponent(alias2)}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ room_id: noAliasRoomId }),
    });

    const listMultiAliases = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(noAliasRoomId)}/aliases`);
    const multiAliases = listMultiAliases.json?.aliases || [];
    recordResult(
      "Directory Lookup",
      "GET /rooms/{roomId}/aliases returns all registered aliases",
      listMultiAliases.status === 200 && multiAliases.includes(alias1) && multiAliases.includes(alias2),
      `Returned: ${multiAliases.join(", ")}`
    );
  }

  // ===========================================================================
  // DIMENSION 5: Public Rooms Directory (Search, Filtering & Member Counts)
  // ===========================================================================
  console.log("\n--- [Dimension 5: Public Rooms Directory (Search, Filtering & Member Counts)] ---");

  {
    // Create 3 public rooms with distinct keywords and 1 private room
    const p1Alias = `p1_alias_${runId}`;
    const p2Alias = `p2_alias_${runId}`;
    const p3Alias = `p3_alias_${runId}`;

    const r1 = await createRoom(alice, {
      preset: "public_chat",
      name: `Quantum Physics Lab ${runId}`,
      topic: "Subatomic entanglement discussions",
      room_alias_name: p1Alias,
    });
    const r2 = await createRoom(alice, {
      preset: "public_chat",
      name: `Retro Video Arcade ${runId}`,
      topic: "16-bit pixel games and nostalgia",
      room_alias_name: p2Alias,
    });
    const r3 = await createRoom(alice, {
      preset: "public_chat",
      name: `Aviation Flight Sim ${runId}`,
      topic: "Fly over mountains and clouds",
      room_alias_name: p3Alias,
    });
    // Private room with topic keyword "Quantum" to test leak prevention
    const rPriv = await createRoom(alice, {
      preset: "private_chat",
      name: `Secret Quantum Society ${runId}`,
      topic: "Classified Quantum research",
    });

    const r1Id = r1.json?.room_id;
    const r2Id = r2.json?.room_id;
    const r3Id = r3.json?.room_id;
    const rPrivId = rPriv.json?.room_id;

    // 5.1 POST /publicRooms filter by name keyword ("Quantum")
    const searchNameRes = await req("/_matrix/client/v3/publicRooms", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filter: { generic_search_term: "Quantum" },
      }),
    });
    const chunkName = searchNameRes.json?.chunk || [];
    const foundR1 = chunkName.some((c: any) => c.room_id === r1Id);
    const foundR2 = chunkName.some((c: any) => c.room_id === r2Id);
    const foundPriv = chunkName.some((c: any) => c.room_id === rPrivId);
    recordResult(
      "Public Rooms Directory",
      "Filter by name matches target room and strictly excludes private room",
      searchNameRes.status === 200 && foundR1 && !foundR2 && !foundPriv,
      `Found R1: ${foundR1}, Found R2: ${foundR2}, Found Priv: ${foundPriv}`
    );

    // 5.2 POST /publicRooms filter by topic keyword ("nostalgia")
    const searchTopicRes = await req("/_matrix/client/v3/publicRooms", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filter: { generic_search_term: "nostalgia" },
      }),
    });
    const chunkTopic = searchTopicRes.json?.chunk || [];
    const foundTopicR2 = chunkTopic.some((c: any) => c.room_id === r2Id);
    const foundTopicR1 = chunkTopic.some((c: any) => c.room_id === r1Id);
    recordResult(
      "Public Rooms Directory",
      "Filter by topic keyword matches target public room",
      searchTopicRes.status === 200 && foundTopicR2 && !foundTopicR1,
      `Found R2: ${foundTopicR2}, Found R1: ${foundTopicR1}`
    );

    // 5.3 POST /publicRooms filter by alias keyword (`p3_alias_${runId}`)
    const searchAliasRes = await req("/_matrix/client/v3/publicRooms", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filter: { generic_search_term: p3Alias },
      }),
    });
    const chunkAlias = searchAliasRes.json?.chunk || [];
    const foundAliasR3 = chunkAlias.some((c: any) => c.room_id === r3Id);
    const foundAliasR1 = chunkAlias.some((c: any) => c.room_id === r1Id);
    recordResult(
      "Public Rooms Directory",
      "Filter by alias keyword matches target public room",
      searchAliasRes.status === 200 && foundAliasR3 && !foundAliasR1,
      `Found R3: ${foundAliasR3}`
    );

    // 5.4 POST /publicRooms filter with zero matches
    const searchNoMatch = await req("/_matrix/client/v3/publicRooms", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        filter: { generic_search_term: `nonexistent_term_${runId}_xyz` },
      }),
    });
    recordResult(
      "Public Rooms Directory",
      "Filter with non-matching term returns empty chunk [] and total_room_count_estimate: 0",
      searchNoMatch.status === 200 && Array.isArray(searchNoMatch.json?.chunk) && searchNoMatch.json.chunk.length === 0 && searchNoMatch.json?.total_room_count_estimate === 0,
      `chunk len: ${searchNoMatch.json?.chunk?.length}, estimate: ${searchNoMatch.json?.total_room_count_estimate}`
    );

    // 5.5 GET /publicRooms with URL query parameter filter
    const getQueryFilterRes = await req(`/_matrix/client/v3/publicRooms?filter=${encodeURIComponent(JSON.stringify({ generic_search_term: "Aviation" }))}`);
    const getChunk = getQueryFilterRes.json?.chunk || [];
    const foundGetR3 = getChunk.some((c: any) => c.room_id === r3Id);
    recordResult(
      "Public Rooms Directory",
      "GET /publicRooms?filter=... JSON parameter resolves and filters properly",
      getQueryFilterRes.status === 200 && foundGetR3,
      `Found R3: ${foundGetR3}`
    );

    // 5.6 Member Count Calculation Lifecycle
    // Create dedicated room for population tracking
    const popRoomName = `Population Dynamics ${runId}`;
    const popCreateRes = await createRoom(alice, {
      preset: "public_chat",
      name: popRoomName,
    });
    const popRoomId = popCreateRes.json?.room_id;

    async function getMemberCount(targetRoomId: string): Promise<number | null> {
      const pRes = await req("/_matrix/client/v3/publicRooms", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filter: { generic_search_term: popRoomName } }),
      });
      const roomEntry = pRes.json?.chunk?.find((c: any) => c.room_id === targetRoomId);
      return roomEntry ? roomEntry.num_joined_members : null;
    }

    // Step A: Initially creator Alice only -> 1
    const countA = await getMemberCount(popRoomId);
    recordResult(
      "Member Count Calculation",
      "Initial room creation reflects num_joined_members: 1",
      countA === 1,
      `Expected 1, got ${countA}`
    );

    // Step B: Bob joins -> 2
    await req(`/_matrix/client/v3/rooms/${encodeURIComponent(popRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({}),
    });
    const countB = await getMemberCount(popRoomId);
    recordResult(
      "Member Count Calculation",
      "Bob joining increments num_joined_members to 2",
      countB === 2,
      `Expected 2, got ${countB}`
    );

    // Step C: Charlie joins -> 3
    await req(`/_matrix/client/v3/rooms/${encodeURIComponent(popRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
      body: JSON.stringify({}),
    });
    const countC = await getMemberCount(popRoomId);
    recordResult(
      "Member Count Calculation",
      "Charlie joining increments num_joined_members to 3",
      countC === 3,
      `Expected 3, got ${countC}`
    );

    // Step D: Bob leaves -> 2
    await req(`/_matrix/client/v3/rooms/${encodeURIComponent(popRoomId)}/leave`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({}),
    });
    const countD = await getMemberCount(popRoomId);
    recordResult(
      "Member Count Calculation",
      "Bob leaving decrements num_joined_members to 2",
      countD === 2,
      `Expected 2, got ${countD}`
    );

    // Step E: Alice kicks Charlie -> 1
    await req(`/_matrix/client/v3/rooms/${encodeURIComponent(popRoomId)}/kick`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ user_id: charlie.userId, reason: "Inactivity" }),
    });
    const countE = await getMemberCount(popRoomId);
    recordResult(
      "Member Count Calculation",
      "Alice kicking Charlie decrements num_joined_members to 1",
      countE === 1,
      `Expected 1, got ${countE}`
    );
  }

  // ===========================================================================
  // DIMENSION 6: Direct Chat Creation & m.direct in KV Account Data
  // ===========================================================================
  console.log("\n--- [Dimension 6: Direct Chat Creation & m.direct in KV Account Data] ---");

  {
    // Fresh user for clean account data testing
    const dmTester = await registerTestUser(`dm_user_${runId}`);

    // 6.1 Baseline: Fresh user has no m.direct account data -> 404 M_NOT_FOUND
    const baselineDirect = await req(
      `/_matrix/client/v3/user/${encodeURIComponent(dmTester.userId)}/account_data/m.direct`,
      { headers: { Authorization: `Bearer ${dmTester.token}` } }
    );
    recordResult(
      "Direct Chat m.direct",
      "Fresh user has no m.direct account data (404 M_NOT_FOUND)",
      baselineDirect.status === 404 && baselineDirect.json?.errcode === "M_NOT_FOUND",
      `status: ${baselineDirect.status}`
    );

    // 6.2 Direct Chat 1 with Bob: is_direct: true, invite: [bob.userId]
    const dm1Res = await createRoom(dmTester, {
      is_direct: true,
      invite: [bob.userId],
      preset: "trusted_private_chat",
    });
    const dm1RoomId = dm1Res.json?.room_id;
    recordResult(
      "Direct Chat m.direct",
      "Direct chat creation succeeds with HTTP 200",
      dm1Res.status === 200 && typeof dm1RoomId === "string",
      `status: ${dm1Res.status}`,
      { status: dm1Res.status, body: dm1Res.json }
    );

    // Verify m.direct in KV account data
    const directRes1 = await req(
      `/_matrix/client/v3/user/${encodeURIComponent(dmTester.userId)}/account_data/m.direct`,
      { headers: { Authorization: `Bearer ${dmTester.token}` } }
    );
    const mDirect1 = directRes1.json;
    recordResult(
      "Direct Chat m.direct",
      "m.direct contains Bob's user ID mapped to array containing direct room ID",
      directRes1.status === 200 &&
        Array.isArray(mDirect1?.[bob.userId]) &&
        mDirect1[bob.userId].includes(dm1RoomId) &&
        mDirect1[bob.userId].length === 1,
      `m.direct: ${JSON.stringify(mDirect1)}`
    );

    // 6.3 Direct Chat 2: Another direct chat with Bob accumulates room IDs without overwriting
    const dm2Res = await createRoom(dmTester, {
      is_direct: true,
      invite: [bob.userId],
    });
    const dm2RoomId = dm2Res.json?.room_id;

    const directRes2 = await req(
      `/_matrix/client/v3/user/${encodeURIComponent(dmTester.userId)}/account_data/m.direct`,
      { headers: { Authorization: `Bearer ${dmTester.token}` } }
    );
    const mDirect2 = directRes2.json;
    recordResult(
      "Direct Chat m.direct",
      "Second direct chat with same user accumulates both room IDs without duplication",
      directRes2.status === 200 &&
        Array.isArray(mDirect2?.[bob.userId]) &&
        mDirect2[bob.userId].includes(dm1RoomId) &&
        mDirect2[bob.userId].includes(dm2RoomId) &&
        mDirect2[bob.userId].length === 2,
      `m.direct[bob]: ${JSON.stringify(mDirect2?.[bob.userId])}`
    );

    // 6.4 Direct Chat 3: Direct chat with Charlie preserves Bob and adds Charlie
    const dm3Res = await createRoom(dmTester, {
      is_direct: true,
      invite: [charlie.userId],
    });
    const dm3RoomId = dm3Res.json?.room_id;

    const directRes3 = await req(
      `/_matrix/client/v3/user/${encodeURIComponent(dmTester.userId)}/account_data/m.direct`,
      { headers: { Authorization: `Bearer ${dmTester.token}` } }
    );
    const mDirect3 = directRes3.json;
    recordResult(
      "Direct Chat m.direct",
      "Direct chat with second user preserves prior user mappings",
      directRes3.status === 200 &&
        mDirect3?.[bob.userId]?.length === 2 &&
        Array.isArray(mDirect3?.[charlie.userId]) &&
        mDirect3[charlie.userId].includes(dm3RoomId),
      `m.direct: ${JSON.stringify(mDirect3)}`
    );

    // 6.5 Non-direct room with invite does NOT pollute m.direct
    const nonDmRes = await createRoom(dmTester, {
      is_direct: false,
      invite: [bob.userId],
      preset: "private_chat",
    });
    const nonDmRoomId = nonDmRes.json?.room_id;

    const directRes4 = await req(
      `/_matrix/client/v3/user/${encodeURIComponent(dmTester.userId)}/account_data/m.direct`,
      { headers: { Authorization: `Bearer ${dmTester.token}` } }
    );
    const mDirect4 = directRes4.json;
    recordResult(
      "Direct Chat m.direct",
      "Non-direct room with invite does NOT append to m.direct account data",
      directRes4.status === 200 &&
        !mDirect4?.[bob.userId]?.includes(nonDmRoomId) &&
        mDirect4?.[bob.userId]?.length === 2,
      `bob direct rooms: ${JSON.stringify(mDirect4?.[bob.userId])}, nonDm: ${nonDmRoomId}`
    );

    // 6.6 Cross-user access boundary: Bob cannot access dmTester's account data -> 403 M_FORBIDDEN
    const crossUserRes = await req(
      `/_matrix/client/v3/user/${encodeURIComponent(dmTester.userId)}/account_data/m.direct`,
      { headers: { Authorization: `Bearer ${bob.token}` } }
    );
    recordResult(
      "Direct Chat m.direct",
      "Cross-user request for account data returns 403 M_FORBIDDEN",
      crossUserRes.status === 403 && crossUserRes.json?.errcode === "M_FORBIDDEN",
      `status: ${crossUserRes.status}`,
      { status: crossUserRes.status, body: crossUserRes.json }
    );
  }

  // ===========================================================================
  // DIMENSION 7: High-Concurrency Stress & Race Conditions
  // ===========================================================================
  console.log("\n--- [Dimension 7: High-Concurrency Stress & Race Conditions] ---");

  {
    // 7.1 Concurrency Race: 10 parallel requests attempting to claim the exact same alias on different rooms
    console.log("[Stress] Launching 10 parallel alias registration requests for identical alias...");
    const raceAlias = `#race_collision_${runId}:${SERVER_DOMAIN}`;

    // Create 10 rooms first
    const roomCreationPromises = Array.from({ length: 10 }, (_, i) =>
      createRoom(alice, { name: `Race Room ${i}` })
    );
    const createdRooms = await Promise.all(roomCreationPromises);
    const raceRoomIds = createdRooms.map((r) => r.json.room_id);

    // Fire 10 simultaneous PUT requests claiming raceAlias
    const racePromises = raceRoomIds.map((rId) =>
      req(`/_matrix/client/v3/directory/room/${encodeURIComponent(raceAlias)}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ room_id: rId }),
      })
    );

    const raceResults = await Promise.all(racePromises);
    const statusCodes = raceResults.map((r) => r.status);
    const num200 = statusCodes.filter((s) => s === 200).length;
    const num409 = statusCodes.filter((s) => s === 409).length;
    const num500 = statusCodes.filter((s) => s >= 500).length;

    recordResult(
      "Concurrency & Stress",
      "Parallel alias race: exactly 1 winner (200), all losers 409 M_EXCLUSIVE, zero 500s",
      num200 === 1 && num409 === 9 && num500 === 0,
      `200s: ${num200}, 409s: ${num409}, 500s: ${num500}, codes: [${statusCodes.join(", ")}]`
    );

    // 7.2 High-Concurrency Room Joins: 15 users joining same room simultaneously
    console.log("[Stress] Provisioning 15 simultaneous joiners...");
    const joiners = await Promise.all(
      Array.from({ length: 15 }, (_, i) => registerTestUser(`joiner_${i}_${runId}`))
    );

    const stressRoomRes = await createRoom(alice, {
      preset: "public_chat",
      name: `High Concurrency Lounge ${runId}`,
    });
    const stressRoomId = stressRoomRes.json?.room_id;

    console.log(`[Stress] Dispatching 15 concurrent joins to room ${stressRoomId}...`);
    const joinPromises = joiners.map((j) =>
      req(`/_matrix/client/v3/rooms/${encodeURIComponent(stressRoomId)}/join`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${j.token}` },
        body: JSON.stringify({}),
      })
    );

    const joinResults = await Promise.all(joinPromises);
    const joinStatuses = joinResults.map((r) => r.status);
    const allJoined200 = joinStatuses.every((s) => s === 200);

    recordResult(
      "Concurrency & Stress",
      "15 concurrent joins all succeed with HTTP 200 without lock contention",
      allJoined200,
      `Success count: ${joinStatuses.filter((s) => s === 200).length}/15`
    );

    // Verify final member count in joined_members
    const finalJoinedRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(stressRoomId)}/joined_members`,
      { headers: { Authorization: `Bearer ${alice.token}` } }
    );
    const memberMap = finalJoinedRes.json?.joined || {};
    const totalMemberCount = Object.keys(memberMap).length;

    recordResult(
      "Concurrency & Stress",
      "joined_members reflects exactly 16 members (1 creator + 15 concurrent joiners)",
      totalMemberCount === 16,
      `Total members: ${totalMemberCount}`
    );
  }

  // ===========================================================================
  // SUMMARY REPORT & VERDICT
  // ===========================================================================
  console.log("\n\n================================================================================");
  console.log(" EMPIRICAL ADVERSARIAL CHALLENGE EXECUTION SUMMARY");
  console.log("================================================================================");
  console.log(` Total Assertions Executed : ${totalExecuted}`);
  console.log(` Passed                    : ${totalPassed}`);
  console.log(` Failed                    : ${totalFailed}`);

  const categories = [...new Set(testCaseResults.map((r) => r.category))];
  console.log("\n Breakdown by Category:");
  for (const cat of categories) {
    const catResults = testCaseResults.filter((r) => r.category === cat);
    const catPassed = catResults.filter((r) => r.passed).length;
    const catFailed = catResults.filter((r) => !r.passed).length;
    console.log(`   - ${cat.padEnd(32)}: ${catPassed}/${catResults.length} passed (${catFailed} failed)`);
  }

  if (totalFailed === 0) {
    console.log("\n================================================================================");
    console.log(" 🎯 EMPIRICAL VERDICT: APPROVE (Zero Failures Across All Boundary & Stress Gates)");
    console.log("================================================================================\n");
    return true;
  } else {
    console.log("\n================================================================================");
    console.log(` 💥 EMPIRICAL VERDICT: CHALLENGE_FAILED (${totalFailed} Failures Detected)`);
    console.log("================================================================================\n");
    return false;
  }
}

// ---------------------------------------------------------------------------
// Main Entrypoint
// ---------------------------------------------------------------------------
async function main() {
  try {
    await startServerIfNeeded();
    const success = await runAdversarialSuite();
    stopServer();
    process.exit(success ? 0 : 1);
  } catch (err: any) {
    console.error(`\n[Fatal Error] Test execution failed:`, err);
    stopServer();
    process.exit(1);
  }
}

main();
