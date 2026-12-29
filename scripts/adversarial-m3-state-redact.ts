/**
 * Empirical Adversarial Test Harness: Milestone 3 Room State Management & Redaction
 * Authored by: challenger_m3_2 (Empirical Challenger)
 * 
 * Target Endpoints & Invariants:
 * 1. State Updating & Single State Event Retrieval:
 *    - PUT /state/{type}/{key} & GET /state/{type}/{key}
 *    - PUT /state/{type} & GET /state/{type} (empty stateKey)
 *    - Update existing state and verify GET returns updated content
 *    - Non-existent room and non-existent state keys return 404 M_NOT_FOUND
 * 2. State Snapshot Retrieval:
 *    - GET /state returns all active state events in room
 *    - Deduplication: only the latest state event for each (type, state_key) is returned
 *    - Timeline/non-state events (state_key IS NULL) are excluded
 *    - Distinct state_keys for the same type are all returned
 * 3. Access Control & Privacy Enforcement:
 *    - Non-member attempting to read private room state snapshot receives 403 M_FORBIDDEN
 *    - Non-member attempting to read single state event in private room receives 403 M_FORBIDDEN
 *    - Unauthenticated request to private room state receives 401 M_UNKNOWN_TOKEN
 *    - Non-member attempting to PUT state receives 403 M_FORBIDDEN
 *    - World-readable room allows non-member read, but forbids non-member write
 * 4. Power Levels & Moderation Enforcement:
 *    - User with PL 0 attempting to PUT state receives 403 M_FORBIDDEN
 *    - User with PL 0 attempting to kick/ban receives 403 M_FORBIDDEN
 *    - User with PL 50 attempting to update restricted state (PL 75) receives 403 M_FORBIDDEN
 *    - Peer moderation forbidden: PL 50 attempting to kick/ban another PL 50 receives 403 M_FORBIDDEN
 *    - Lower PL attempting to kick/ban higher PL (PL 50 vs PL 100) receives 403 M_FORBIDDEN
 *    - Moderator (PL 50) legitimately kicks/bans/unbans PL 0 user (200 OK)
 * 5. Redaction & D1 Content Scrubbing:
 *    - PUT /redact/{eventId}/{txnId} returns redaction event_id
 *    - Direct SQLite D1 query: verify content in events table is scrubbed to '{}'
 *    - Direct state retrieval of redacted event returns empty content {}
 *    - Target event non-existent -> 404 M_NOT_FOUND
 *    - Non-sender with insufficient power level attempting to redact -> 403 M_FORBIDDEN
 *    - Sender can redact own event; moderator can redact other's event
 * 6. Transaction ID Idempotency:
 *    - Retransmitting PUT /redact with identical txnId returns identical event_id
 *    - Retransmitting PUT /redact with different txnId returns a new event_id
 * 7. Boundary & Adversarial Edge Cases:
 *    - Unicode / special characters in state keys
 *    - High-frequency sequential state updates
 *    - Percent-encoded state keys & URI malformed resilience
 */

import { spawn, execSync, execFileSync, type ChildProcess } from "node:child_process";
import process from "node:process";

const TEST_URL = process.env.TEST_URL || "http://127.0.0.1:8788";
const parsedUrl = new URL(TEST_URL);
const SERVER_HOST = parsedUrl.hostname;
const SERVER_PORT = parseInt(parsedUrl.port || "8788", 10);
const SKIP_SERVER = Boolean(process.env.SKIP_SERVER);
const VERBOSE = Boolean(process.env.VERBOSE) || process.argv.includes("--verbose");

let serverProcess: ChildProcess | null = null;
let totalExecuted = 0;
let totalPassed = 0;
let totalFailed = 0;

export interface TestResult {
  category: string;
  name: string;
  passed: boolean;
  details?: string;
  durationMs?: number;
  raw?: any;
}

const testResults: TestResult[] = [];

function recordResult(
  category: string,
  name: string,
  passed: boolean,
  details?: string,
  raw?: any,
  durationMs?: number
) {
  totalExecuted++;
  testResults.push({ category, name, passed, details, durationMs, raw });
  if (passed) {
    totalPassed++;
    console.log(`  ✅ [PASS] [${category}] ${name}${durationMs !== undefined ? ` (${durationMs}ms)` : ""}`);
  } else {
    totalFailed++;
    console.error(`  ❌ [FAIL] [${category}] ${name}`);
    if (details) console.error(`     Reason: ${details}`);
    if (raw) console.error(`     Raw: ${typeof raw === "string" ? raw : JSON.stringify(raw)}`);
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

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
    console.log(`[Lifecycle] --skip-server specified. Using ${TEST_URL}`);
    return;
  }

  if (await isServerHealthy()) {
    console.log(`[Lifecycle] Server is already online at ${TEST_URL}`);
    return;
  }

  console.log(`[Lifecycle] Spawning local wrangler dev server on ${TEST_URL}...`);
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
      `SERVER_NAME:${SERVER_HOST}:${SERVER_PORT}`,
      "--var",
      "TURN_SHARED_SECRET:change-me-in-production",
    ],
    {
      stdio: "pipe",
      shell: true,
      detached: false,
    }
  );

  for (let i = 0; i < 40; i++) {
    await sleep(500);
    if (await isServerHealthy()) {
      console.log(`[Lifecycle] Server ready at ${TEST_URL}`);
      return;
    }
  }

  throw new Error(`Server failed to start at ${TEST_URL} within 20s`);
}

function stopServer(): void {
  if (serverProcess) {
    console.log("[Lifecycle] Stopping spawned wrangler dev process...");
    serverProcess.kill("SIGINT");
    serverProcess = null;
  }
}

/**
 * Executes a direct SQL query against local D1 database via wrangler CLI
 */
function queryD1(sql: string): any[] {
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const stdout = execFileSync(
        "npx",
        ["wrangler", "d1", "execute", "chat_db", "--local", "--json", `--command=${sql}`],
        { encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"] }
      );
      const jsonStart = stdout.indexOf("[");
      if (jsonStart === -1) return [];
      const parsed = JSON.parse(stdout.slice(jsonStart));
      if (Array.isArray(parsed) && parsed[0]?.results) {
        return parsed[0].results;
      }
      return [];
    } catch (err: any) {
      if (attempt === 2) {
        console.error("D1 query error:", err.message);
        return [];
      }
      execSync("sleep 0.15");
    }
  }
  return [];
}

// ---------------------------------------------------------------------------
// Main Test Runner
// ---------------------------------------------------------------------------
async function main() {
  const startTime = Date.now();
  console.log("================================================================================");
  console.log(" EMPIRICAL ADVERSARIAL CHALLENGE: MILESTONE 3 ROOM STATE & REDACTION");
  console.log(` Target: ${TEST_URL} | Time: ${new Date().toISOString()}`);
  console.log("================================================================================\n");

  try {
    await startServerIfNeeded();

    const runId = Math.random().toString(36).substring(2, 9);
    console.log(`[Setup] Run ID: ${runId}`);

    // Register test personas:
    // Alice (Room Creator, PL 100)
    // Bob (Admin/Moderator, PL 50)
    // Charlie (Regular User, PL 0)
    // Dave (Second Moderator, PL 50)
    // Eve (Non-Member / Adversary)
    const personas: Record<string, { token: string; userId: string }> = {};
    for (const name of ["alice", "bob", "charlie", "dave", "eve"]) {
      const username = `${name}_m3_${runId}`;
      const reg = await req("/_matrix/client/v3/register", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password: `SecretPass_${name}_123!` }),
      });
      if (reg.status !== 200 || !reg.json?.access_token) {
        throw new Error(`Failed to register ${name}: status ${reg.status} ${reg.text}`);
      }
      personas[name] = { token: reg.json.access_token, userId: reg.json.user_id };
    }
    console.log("[Setup] All 5 test personas registered successfully.\n");

    const alice = personas.alice;
    const bob = personas.bob;
    const charlie = personas.charlie;
    const dave = personas.dave;
    const eve = personas.eve;

    // Create a private room owned by Alice
    const createPrivateRes = await req("/_matrix/client/v3/createRoom", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${alice.token}`,
      },
      body: JSON.stringify({
        preset: "private_chat",
        name: "Alice Private Sanctuary",
        topic: "Initial Private Topic",
      }),
    });
    if (createPrivateRes.status !== 200 || !createPrivateRes.json?.room_id) {
      throw new Error(`Failed to create private room: ${createPrivateRes.text}`);
    }
    const privateRoomId = createPrivateRes.json.room_id;
    console.log(`[Setup] Private room created: ${privateRoomId}`);

    // Create a public room owned by Alice
    const createPublicRes = await req("/_matrix/client/v3/createRoom", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${alice.token}`,
      },
      body: JSON.stringify({
        preset: "public_chat",
        name: "Alice Public Agora",
        topic: "Initial Public Topic",
      }),
    });
    if (createPublicRes.status !== 200 || !createPublicRes.json?.room_id) {
      throw new Error(`Failed to create public room: ${createPublicRes.text}`);
    }
    const publicRoomId = createPublicRes.json.room_id;
    console.log(`[Setup] Public room created: ${publicRoomId}`);

    // Have Bob, Charlie, Dave join the public room
    for (const p of [bob, charlie, dave]) {
      const j = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/join`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${p.token}` },
        body: JSON.stringify({}),
      });
      if (j.status !== 200) {
        throw new Error(`Failed to join user to public room: ${j.text}`);
      }
    }

    // =========================================================================
    // CATEGORY 1: State Event Updating & Single State Event Retrieval
    // =========================================================================
    console.log("\n--- Category 1: State Event Updating & Single State Event Retrieval ---");

    // 1.1 PUT state event with non-empty state_key
    const putTopicKeyRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.announcement/key_alpha`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ headline: "Alpha Announcement v1" }),
      }
    );
    const alphaEvId1 = putTopicKeyRes.json?.event_id;
    recordResult(
      "State-CRUD",
      "PUT /state/{type}/{key} returns 200 with event_id",
      putTopicKeyRes.status === 200 && typeof alphaEvId1 === "string" && alphaEvId1.startsWith("$"),
      `Status: ${putTopicKeyRes.status}, event_id: ${alphaEvId1}`,
      putTopicKeyRes.json,
      putTopicKeyRes.durationMs
    );

    // 1.2 GET single state event with non-empty state_key
    const getTopicKeyRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.announcement/key_alpha`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "State-CRUD",
      "GET /state/{type}/{key} returns event content directly",
      getTopicKeyRes.status === 200 && getTopicKeyRes.json?.headline === "Alpha Announcement v1",
      `Status: ${getTopicKeyRes.status}, body: ${JSON.stringify(getTopicKeyRes.json)}`,
      getTopicKeyRes.json,
      getTopicKeyRes.durationMs
    );

    // 1.3 PUT state event without state_key (empty string key)
    const putNameRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/m.room.name`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ name: "Renamed Public Agora" }),
      }
    );
    const nameEvId = putNameRes.json?.event_id;
    recordResult(
      "State-CRUD",
      "PUT /state/{type} (empty stateKey) updates room name and returns event_id",
      putNameRes.status === 200 && typeof nameEvId === "string",
      `Status: ${putNameRes.status}, event_id: ${nameEvId}`,
      putNameRes.json,
      putNameRes.durationMs
    );

    // 1.4 GET single state event without state_key (empty string key)
    const getNameRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/m.room.name`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "State-CRUD",
      "GET /state/{type} (empty stateKey) returns room name content directly",
      getNameRes.status === 200 && getNameRes.json?.name === "Renamed Public Agora",
      `Status: ${getNameRes.status}, body: ${JSON.stringify(getNameRes.json)}`,
      getNameRes.json,
      getNameRes.durationMs
    );

    // 1.5 Update existing state event: overwrite key_alpha
    const putTopicKeyRes2 = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.announcement/key_alpha`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ headline: "Alpha Announcement v2 - Updated" }),
      }
    );
    const alphaEvId2 = putTopicKeyRes2.json?.event_id;
    recordResult(
      "State-CRUD",
      "Overwriting state event generates distinct new event_id",
      putTopicKeyRes2.status === 200 && typeof alphaEvId2 === "string" && alphaEvId2 !== alphaEvId1,
      `Old: ${alphaEvId1}, New: ${alphaEvId2}`,
      putTopicKeyRes2.json,
      putTopicKeyRes2.durationMs
    );

    // 1.6 GET returns latest updated state content
    const getTopicKeyRes2 = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.announcement/key_alpha`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "State-CRUD",
      "GET /state/{type}/{key} returns latest updated state content",
      getTopicKeyRes2.status === 200 && getTopicKeyRes2.json?.headline === "Alpha Announcement v2 - Updated",
      `Expected 'Alpha Announcement v2 - Updated', got: ${JSON.stringify(getTopicKeyRes2.json)}`,
      getTopicKeyRes2.json,
      getTopicKeyRes2.durationMs
    );

    // 1.7 Non-existent state event returns 404 M_NOT_FOUND
    const getMissingState = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.does.not.exist/no_key`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "State-CRUD",
      "GET /state/{type}/{key} for non-existent event returns 404 M_NOT_FOUND",
      getMissingState.status === 404 && getMissingState.json?.errcode === "M_NOT_FOUND",
      `Status: ${getMissingState.status}, errcode: ${getMissingState.json?.errcode}`,
      getMissingState.json,
      getMissingState.durationMs
    );

    // 1.8 Non-existent room state returns 404 M_NOT_FOUND
    const getMissingRoomState = await req(
      "/_matrix/client/v3/rooms/!nonexistent_room_xyz:localhost:8788/state/m.room.name",
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "State-CRUD",
      "GET /state on non-existent room returns 404 M_NOT_FOUND",
      getMissingRoomState.status === 404 && getMissingRoomState.json?.errcode === "M_NOT_FOUND",
      `Status: ${getMissingRoomState.status}, errcode: ${getMissingRoomState.json?.errcode}`,
      getMissingRoomState.json,
      getMissingRoomState.durationMs
    );

    // 1.9 Malformed JSON body on PUT state returns 400 M_BAD_JSON
    const putBadJson = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.bad/k`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: "{ this is invalid json !!!",
      }
    );
    recordResult(
      "State-CRUD",
      "PUT /state with malformed JSON body returns 400 M_BAD_JSON",
      putBadJson.status === 400 && putBadJson.json?.errcode === "M_BAD_JSON",
      `Status: ${putBadJson.status}, errcode: ${putBadJson.json?.errcode}`,
      putBadJson.json,
      putBadJson.durationMs
    );

    // =========================================================================
    // CATEGORY 2: State Snapshot Retrieval (GET /state)
    // =========================================================================
    console.log("\n--- Category 2: State Snapshot Retrieval (GET /state) ---");

    // Add multiple state keys for same type
    await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.multi/beta`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ index: 2 }),
      }
    );
    await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.multi/gamma`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ index: 3 }),
      }
    );

    const fullSnapshotRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );

    const isArray = Array.isArray(fullSnapshotRes.json);
    const stateEvents = isArray ? fullSnapshotRes.json : [];
    recordResult(
      "State-Snapshot",
      "GET /state returns JSON array of state events",
      fullSnapshotRes.status === 200 && isArray && stateEvents.length > 0,
      `Status: ${fullSnapshotRes.status}, count: ${stateEvents.length}`,
      { count: stateEvents.length },
      fullSnapshotRes.durationMs
    );

    // Check presence of foundational state events
    const hasCreate = stateEvents.some((e: any) => e.type === "m.room.create");
    const hasJoinRules = stateEvents.some((e: any) => e.type === "m.room.join_rules");
    const hasPowerLevels = stateEvents.some((e: any) => e.type === "m.room.power_levels");
    const hasHistoryVis = stateEvents.some((e: any) => e.type === "m.room.history_visibility");
    const hasMembers = stateEvents.some((e: any) => e.type === "m.room.member");

    recordResult(
      "State-Snapshot",
      "Snapshot contains all foundational state event types (create, join_rules, power_levels, history_visibility, member)",
      hasCreate && hasJoinRules && hasPowerLevels && hasHistoryVis && hasMembers,
      `create:${hasCreate}, join_rules:${hasJoinRules}, power_levels:${hasPowerLevels}, history:${hasHistoryVis}, members:${hasMembers}`,
      null
    );

    // Active state deduplication: exactly one m.room.name event in snapshot, matching latest name
    const nameEvents = stateEvents.filter((e: any) => e.type === "m.room.name");
    recordResult(
      "State-Snapshot",
      "Active state deduplication: snapshot contains exactly 1 m.room.name event with latest content",
      nameEvents.length === 1 && nameEvents[0].content?.name === "Renamed Public Agora",
      `Count: ${nameEvents.length}, content: ${JSON.stringify(nameEvents[0]?.content)}`,
      nameEvents
    );

    // Deduplication check on updated announcement
    const annEvents = stateEvents.filter(
      (e: any) => e.type === "org.custom.announcement" && e.state_key === "key_alpha"
    );
    recordResult(
      "State-Snapshot",
      "Active state deduplication: updated key_alpha only appears once with latest content",
      annEvents.length === 1 && annEvents[0].content?.headline === "Alpha Announcement v2 - Updated",
      `Count: ${annEvents.length}, headline: ${annEvents[0]?.content?.headline}`,
      annEvents
    );

    // Multiple distinct state keys for org.custom.multi both present
    const multiBeta = stateEvents.find(
      (e: any) => e.type === "org.custom.multi" && e.state_key === "beta"
    );
    const multiGamma = stateEvents.find(
      (e: any) => e.type === "org.custom.multi" && e.state_key === "gamma"
    );
    recordResult(
      "State-Snapshot",
      "Distinct state_keys for same event type are preserved simultaneously in snapshot",
      Boolean(multiBeta) && Boolean(multiGamma),
      `beta: ${Boolean(multiBeta)}, gamma: ${Boolean(multiGamma)}`,
      null
    );

    // Snapshot on non-existent room returns 404 M_NOT_FOUND
    const nonExistentSnapshot = await req(
      "/_matrix/client/v3/rooms/!doesnotexist:localhost:8788/state",
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "State-Snapshot",
      "GET /state on non-existent room returns 404 M_NOT_FOUND",
      nonExistentSnapshot.status === 404 && nonExistentSnapshot.json?.errcode === "M_NOT_FOUND",
      `Status: ${nonExistentSnapshot.status}, errcode: ${nonExistentSnapshot.json?.errcode}`,
      nonExistentSnapshot.json,
      nonExistentSnapshot.durationMs
    );

    // =========================================================================
    // CATEGORY 3: Access Control & Privacy Enforcement
    // =========================================================================
    console.log("\n--- Category 3: Access Control & Privacy Enforcement ---");

    // 3.1 Non-member Eve reading private room state snapshot -> 403 M_FORBIDDEN
    const evePrivateSnapshot = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/state`,
      {
        headers: { Authorization: `Bearer ${eve.token}` },
      }
    );
    recordResult(
      "Access-Control",
      "Non-member attempting to read private room state snapshot receives 403 M_FORBIDDEN",
      evePrivateSnapshot.status === 403 && evePrivateSnapshot.json?.errcode === "M_FORBIDDEN",
      `Status: ${evePrivateSnapshot.status}, errcode: ${evePrivateSnapshot.json?.errcode}`,
      evePrivateSnapshot.json,
      evePrivateSnapshot.durationMs
    );

    // 3.2 Non-member Eve reading single state event in private room -> 403 M_FORBIDDEN
    const evePrivateSingle = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/state/m.room.name`,
      {
        headers: { Authorization: `Bearer ${eve.token}` },
      }
    );
    recordResult(
      "Access-Control",
      "Non-member attempting to read single state event in private room receives 403 M_FORBIDDEN",
      evePrivateSingle.status === 403 && evePrivateSingle.json?.errcode === "M_FORBIDDEN",
      `Status: ${evePrivateSingle.status}, errcode: ${evePrivateSingle.json?.errcode}`,
      evePrivateSingle.json,
      evePrivateSingle.durationMs
    );

    // 3.3 Unauthenticated request to private room state snapshot -> 401 M_UNKNOWN_TOKEN
    const unauthPrivateSnapshot = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/state`
    );
    recordResult(
      "Access-Control",
      "Unauthenticated request to private room state snapshot receives 401 M_UNKNOWN_TOKEN",
      unauthPrivateSnapshot.status === 401 && unauthPrivateSnapshot.json?.errcode === "M_UNKNOWN_TOKEN",
      `Status: ${unauthPrivateSnapshot.status}, errcode: ${unauthPrivateSnapshot.json?.errcode}`,
      unauthPrivateSnapshot.json,
      unauthPrivateSnapshot.durationMs
    );

    // 3.4 Unauthenticated request to private room single state event -> 401 M_UNKNOWN_TOKEN
    const unauthPrivateSingle = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/state/m.room.name`
    );
    recordResult(
      "Access-Control",
      "Unauthenticated request to private room single state receives 401 M_UNKNOWN_TOKEN",
      unauthPrivateSingle.status === 401 && unauthPrivateSingle.json?.errcode === "M_UNKNOWN_TOKEN",
      `Status: ${unauthPrivateSingle.status}, errcode: ${unauthPrivateSingle.json?.errcode}`,
      unauthPrivateSingle.json,
      unauthPrivateSingle.durationMs
    );

    // 3.5 Non-member attempting to PUT state into private room -> 403 M_FORBIDDEN
    const evePutPrivate = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/state/m.room.topic`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
        body: JSON.stringify({ topic: "Hacked by Eve" }),
      }
    );
    recordResult(
      "Access-Control",
      "Non-member attempting to PUT state into private room receives 403 M_FORBIDDEN",
      evePutPrivate.status === 403 && evePutPrivate.json?.errcode === "M_FORBIDDEN",
      `Status: ${evePutPrivate.status}, errcode: ${evePutPrivate.json?.errcode}`,
      evePutPrivate.json,
      evePutPrivate.durationMs
    );

    // 3.6 World-readable room behavior
    // Create a room with history_visibility: world_readable
    const createWorldRoom = await req("/_matrix/client/v3/createRoom", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({
        preset: "public_chat",
        name: "World Readable Library",
        initial_state: [
          {
            type: "m.room.history_visibility",
            content: { history_visibility: "world_readable" },
          },
        ],
      }),
    });
    const worldRoomId = createWorldRoom.json?.room_id;

    // Non-member Eve reading state of world-readable room -> 200 OK
    const eveWorldSnapshot = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(worldRoomId)}/state`,
      {
        headers: { Authorization: `Bearer ${eve.token}` },
      }
    );
    recordResult(
      "Access-Control",
      "Non-member CAN read state snapshot of world_readable room (200 OK)",
      eveWorldSnapshot.status === 200 && Array.isArray(eveWorldSnapshot.json),
      `Status: ${eveWorldSnapshot.status}`,
      eveWorldSnapshot.json,
      eveWorldSnapshot.durationMs
    );

    // But non-member Eve CANNOT PUT state into world_readable room -> 403 M_FORBIDDEN
    const evePutWorld = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(worldRoomId)}/state/m.room.name`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
        body: JSON.stringify({ name: "Eve Defaces Library" }),
      }
    );
    recordResult(
      "Access-Control",
      "Non-member CANNOT PUT state into world_readable room (403 M_FORBIDDEN)",
      evePutWorld.status === 403 && evePutWorld.json?.errcode === "M_FORBIDDEN",
      `Status: ${evePutWorld.status}, errcode: ${evePutWorld.json?.errcode}`,
      evePutWorld.json,
      evePutWorld.durationMs
    );

    // 3.7 Left user access: Charlie leaves public room and attempts state read on non-world-readable private room
    // Invite Charlie to private room, Charlie joins, Charlie leaves, then Charlie reads private state
    await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/invite`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ user_id: charlie.userId }),
    });
    await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
      body: JSON.stringify({}),
    });
    // Charlie leaves
    await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/leave`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
      body: JSON.stringify({}),
    });
    // Charlie attempts to read state of private room after leaving
    const charlieLeftRead = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/state`,
      {
        headers: { Authorization: `Bearer ${charlie.token}` },
      }
    );
    recordResult(
      "Access-Control",
      "User who has left private room receives 403 M_FORBIDDEN on GET /state",
      charlieLeftRead.status === 403 && charlieLeftRead.json?.errcode === "M_FORBIDDEN",
      `Status: ${charlieLeftRead.status}, errcode: ${charlieLeftRead.json?.errcode}`,
      charlieLeftRead.json,
      charlieLeftRead.durationMs
    );

    // =========================================================================
    // CATEGORY 4: Power Levels & Moderation Enforcement
    // =========================================================================
    console.log("\n--- Category 4: Power Levels & Moderation Enforcement ---");

    // In publicRoomId:
    // Alice is Creator (PL 100).
    // Bob, Charlie, Dave are default joined users (PL 0).

    // 4.1 Regular user (Charlie, PL 0) attempting to update state -> 403 M_FORBIDDEN
    const charliePutState = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/m.room.topic`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
        body: JSON.stringify({ topic: "Charlie Has No Power" }),
      }
    );
    recordResult(
      "Power-Levels",
      "User with default power level (PL 0) attempting to update state receives 403 M_FORBIDDEN",
      charliePutState.status === 403 && charliePutState.json?.errcode === "M_FORBIDDEN",
      `Status: ${charliePutState.status}, errcode: ${charliePutState.json?.errcode}`,
      charliePutState.json,
      charliePutState.durationMs
    );

    // 4.2 Regular user (Charlie, PL 0) attempting to kick Dave -> 403 M_FORBIDDEN
    const charlieKickDave = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/kick`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
        body: JSON.stringify({ user_id: dave.userId, reason: "Unauthorized kick attempt" }),
      }
    );
    recordResult(
      "Power-Levels",
      "User with default power level (PL 0) attempting to kick receives 403 M_FORBIDDEN",
      charlieKickDave.status === 403 && charlieKickDave.json?.errcode === "M_FORBIDDEN",
      `Status: ${charlieKickDave.status}, errcode: ${charlieKickDave.json?.errcode}`,
      charlieKickDave.json,
      charlieKickDave.durationMs
    );

    // 4.3 Regular user (Charlie, PL 0) attempting to ban Dave -> 403 M_FORBIDDEN
    const charlieBanDave = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/ban`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
        body: JSON.stringify({ user_id: dave.userId, reason: "Unauthorized ban attempt" }),
      }
    );
    recordResult(
      "Power-Levels",
      "User with default power level (PL 0) attempting to ban receives 403 M_FORBIDDEN",
      charlieBanDave.status === 403 && charlieBanDave.json?.errcode === "M_FORBIDDEN",
      `Status: ${charlieBanDave.status}, errcode: ${charlieBanDave.json?.errcode}`,
      charlieBanDave.json,
      charlieBanDave.durationMs
    );

    // Promote Bob to Moderator (PL 50) and Dave to Moderator (PL 50)
    // Also configure restricted state event: org.custom.admin_restricted requires PL 75
    const plUpdateRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/m.room.power_levels`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({
          users: {
            [alice.userId]: 100,
            [bob.userId]: 50,
            [dave.userId]: 50,
            [charlie.userId]: 0,
          },
          users_default: 0,
          events: {
            "org.custom.admin_restricted": 75,
          },
          events_default: 0,
          state_default: 50,
          ban: 50,
          kick: 50,
          redact: 50,
          invite: 50,
        }),
      }
    );
    recordResult(
      "Power-Levels",
      "Creator updates m.room.power_levels with custom user levels & restricted events",
      plUpdateRes.status === 200,
      `Status: ${plUpdateRes.status}`,
      plUpdateRes.json,
      plUpdateRes.durationMs
    );

    // 4.4 Restricted state event: Bob (PL 50) attempting to update org.custom.admin_restricted (PL 75) -> 403 M_FORBIDDEN
    const bobRestrictedUpdate = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.admin_restricted`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
        body: JSON.stringify({ setting: "Bob trying to bypass restricted level" }),
      }
    );
    recordResult(
      "Power-Levels",
      "User with insufficient power level (PL 50 < PL 75) attempting to update restricted state receives 403 M_FORBIDDEN",
      bobRestrictedUpdate.status === 403 && bobRestrictedUpdate.json?.errcode === "M_FORBIDDEN",
      `Status: ${bobRestrictedUpdate.status}, errcode: ${bobRestrictedUpdate.json?.errcode}`,
      bobRestrictedUpdate.json,
      bobRestrictedUpdate.durationMs
    );

    // Alice (PL 100 >= PL 75) updating restricted state -> 200 OK
    const aliceRestrictedUpdate = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.admin_restricted`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ setting: "Alice permitted high-level setting" }),
      }
    );
    recordResult(
      "Power-Levels",
      "Room creator (PL 100 >= PL 75) successfully updates restricted state (200 OK)",
      aliceRestrictedUpdate.status === 200 && typeof aliceRestrictedUpdate.json?.event_id === "string",
      `Status: ${aliceRestrictedUpdate.status}, event_id: ${aliceRestrictedUpdate.json?.event_id}`,
      aliceRestrictedUpdate.json,
      aliceRestrictedUpdate.durationMs
    );

    // 4.5 Peer Moderation: Bob (PL 50) attempting to kick Dave (PL 50) -> 403 M_FORBIDDEN
    // Rule: caller level must be strictly greater than target level
    const bobKickDave = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/kick`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
        body: JSON.stringify({ user_id: dave.userId, reason: "Peer kick attempt" }),
      }
    );
    recordResult(
      "Power-Levels",
      "Moderator (PL 50) attempting peer kick against equal moderator (PL 50) receives 403 M_FORBIDDEN",
      bobKickDave.status === 403 && bobKickDave.json?.errcode === "M_FORBIDDEN",
      `Status: ${bobKickDave.status}, errcode: ${bobKickDave.json?.errcode}`,
      bobKickDave.json,
      bobKickDave.durationMs
    );

    // 4.6 Peer Moderation: Bob (PL 50) attempting to ban Dave (PL 50) -> 403 M_FORBIDDEN
    const bobBanDave = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/ban`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
        body: JSON.stringify({ user_id: dave.userId, reason: "Peer ban attempt" }),
      }
    );
    recordResult(
      "Power-Levels",
      "Moderator (PL 50) attempting peer ban against equal moderator (PL 50) receives 403 M_FORBIDDEN",
      bobBanDave.status === 403 && bobBanDave.json?.errcode === "M_FORBIDDEN",
      `Status: ${bobBanDave.status}, errcode: ${bobBanDave.json?.errcode}`,
      bobBanDave.json,
      bobBanDave.durationMs
    );

    // 4.7 Lower PL attempting to kick/ban higher PL: Bob (PL 50) attempting to kick Alice (PL 100) -> 403 M_FORBIDDEN
    const bobKickAlice = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/kick`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
        body: JSON.stringify({ user_id: alice.userId, reason: "Insurrection attempt" }),
      }
    );
    recordResult(
      "Power-Levels",
      "Moderator (PL 50) attempting to kick Room Creator (PL 100) receives 403 M_FORBIDDEN",
      bobKickAlice.status === 403 && bobKickAlice.json?.errcode === "M_FORBIDDEN",
      `Status: ${bobKickAlice.status}, errcode: ${bobKickAlice.json?.errcode}`,
      bobKickAlice.json,
      bobKickAlice.durationMs
    );

    // 4.8 Legitimate Moderator Kick: Bob (PL 50) kicks Charlie (PL 0) -> 200 OK
    const bobKickCharlie = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/kick`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
        body: JSON.stringify({ user_id: charlie.userId, reason: "Spamming the lounge" }),
      }
    );
    recordResult(
      "Power-Levels",
      "Moderator (PL 50) legitimately kicks regular user (PL 0) (200 OK)",
      bobKickCharlie.status === 200,
      `Status: ${bobKickCharlie.status}`,
      bobKickCharlie.json,
      bobKickCharlie.durationMs
    );

    // Verify Charlie's membership is now 'leave' in D1 room_members
    const charlieMemberRow = queryD1(
      `SELECT membership FROM room_members WHERE room_id = '${publicRoomId}' AND user_id = '${charlie.userId}'`
    );
    recordResult(
      "Power-Levels",
      "Kicked user projection in room_members table is updated to 'leave' or removed",
      charlieMemberRow.length === 0 || charlieMemberRow[0]?.membership === "leave",
      `D1 records: ${JSON.stringify(charlieMemberRow)}`,
      charlieMemberRow
    );

    // Charlie rejoins
    await req(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/join`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
      body: JSON.stringify({}),
    });

    // 4.9 Legitimate Moderator Ban: Bob (PL 50) bans Charlie (PL 0) -> 200 OK
    const bobBanCharlie = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/ban`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
        body: JSON.stringify({ user_id: charlie.userId, reason: "Repeated misconduct" }),
      }
    );
    recordResult(
      "Power-Levels",
      "Moderator (PL 50) legitimately bans regular user (PL 0) (200 OK)",
      bobBanCharlie.status === 200,
      `Status: ${bobBanCharlie.status}`,
      bobBanCharlie.json,
      bobBanCharlie.durationMs
    );

    // 4.10 Banned user cannot rejoin -> 403 M_FORBIDDEN
    const charlieRejoinBanned = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
        body: JSON.stringify({}),
      }
    );
    recordResult(
      "Power-Levels",
      "Banned user attempting to rejoin receives 403 M_FORBIDDEN",
      charlieRejoinBanned.status === 403 && charlieRejoinBanned.json?.errcode === "M_FORBIDDEN",
      `Status: ${charlieRejoinBanned.status}, errcode: ${charlieRejoinBanned.json?.errcode}`,
      charlieRejoinBanned.json,
      charlieRejoinBanned.durationMs
    );

    // 4.11 Moderator unbans user -> 200 OK
    const bobUnbanCharlie = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/unban`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
        body: JSON.stringify({ user_id: charlie.userId }),
      }
    );
    recordResult(
      "Power-Levels",
      "Moderator (PL 50) unbans user (200 OK)",
      bobUnbanCharlie.status === 200,
      `Status: ${bobUnbanCharlie.status}`,
      bobUnbanCharlie.json,
      bobUnbanCharlie.durationMs
    );

    // Now Charlie can rejoin
    const charlieRejoinUnbanned = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/join`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
        body: JSON.stringify({}),
      }
    );
    recordResult(
      "Power-Levels",
      "Unbanned user can successfully rejoin room (200 OK)",
      charlieRejoinUnbanned.status === 200,
      `Status: ${charlieRejoinUnbanned.status}`,
      charlieRejoinUnbanned.json,
      charlieRejoinUnbanned.durationMs
    );

    // =========================================================================
    // CATEGORY 5: Redaction & D1 Content Scrubbing
    // =========================================================================
    console.log("\n--- Category 5: Redaction & D1 Content Scrubbing ---");

    // 5.1 Create a state event with confidential payload
    const SECRET_KEY = `SUPER_CONFIDENTIAL_KEY_${runId}_XYZ`;
    const putSecretRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.classified.credentials/token1`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({
          api_key: SECRET_KEY,
          admin_notes: "Do not expose in public channels",
        }),
      }
    );
    const targetSecretEventId = putSecretRes.json?.event_id;
    recordResult(
      "Redaction",
      "Target event created for redaction test",
      putSecretRes.status === 200 && typeof targetSecretEventId === "string",
      `Event ID: ${targetSecretEventId}`,
      putSecretRes.json,
      putSecretRes.durationMs
    );

    // Verify raw D1 table BEFORE redaction contains SECRET_KEY
    const d1PreRedact = queryD1(
      `SELECT content FROM events WHERE event_id = '${targetSecretEventId}'`
    );
    const preContent = d1PreRedact[0]?.content || "";
    recordResult(
      "Redaction",
      "Empirical D1 check: events table contains unscrubbed secret content prior to redaction",
      preContent.includes(SECRET_KEY),
      `D1 pre-redaction content: ${preContent.slice(0, 80)}...`,
      preContent
    );

    // 5.2 Redact target event via PUT /redact/{eventId}/{txnId}
    const redactTxnId1 = `txn_redact_alpha_${runId}`;
    const redactRes1 = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/redact/${encodeURIComponent(targetSecretEventId)}/${encodeURIComponent(redactTxnId1)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ reason: "Accidental credential exposure" }),
      }
    );
    const redactEventId1 = redactRes1.json?.event_id;
    recordResult(
      "Redaction",
      "PUT /redact/{eventId}/{txnId} succeeds and returns redaction event_id",
      redactRes1.status === 200 && typeof redactEventId1 === "string" && redactEventId1.startsWith("$"),
      `Status: ${redactRes1.status}, redaction event_id: ${redactEventId1}`,
      redactRes1.json,
      redactRes1.durationMs
    );

    // 5.3 EMPIRICAL D1 SCRUBBING VERIFICATION:
    // Query D1 table directly to verify content is strictly '{}' and SECRET_KEY is gone!
    const d1PostRedact = queryD1(
      `SELECT content FROM events WHERE event_id = '${targetSecretEventId}'`
    );
    const postContent = d1PostRedact[0]?.content || "";
    recordResult(
      "Redaction",
      "Empirical D1 check: events.content strictly scrubbed to '{}' in SQLite database",
      postContent === "{}" && !postContent.includes(SECRET_KEY),
      `D1 post-redaction content: '${postContent}' (contains secret: ${postContent.includes(SECRET_KEY)})`,
      postContent
    );

    // 5.4 Empirical State Retrieval of Redacted Event via GET /state/{type}/{key}
    const getRedactedState = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.classified.credentials/token1`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Redaction",
      "GET /state/{type}/{key} on redacted event returns empty object {}",
      getRedactedState.status === 200 &&
        typeof getRedactedState.json === "object" &&
        Object.keys(getRedactedState.json).length === 0,
      `Returned: ${JSON.stringify(getRedactedState.json)}`,
      getRedactedState.json,
      getRedactedState.durationMs
    );

    // 5.5 Check Redaction Event Record in D1
    const d1RedactionEvent = queryD1(
      `SELECT type, sender, content, state_key FROM events WHERE event_id = '${redactEventId1}'`
    );
    let parsedRedactionContent: any = {};
    try {
      parsedRedactionContent = JSON.parse(d1RedactionEvent[0]?.content || "{}");
    } catch {}
    recordResult(
      "Redaction",
      "Empirical D1 check: m.room.redaction event inserted with redacts pointer and reason",
      d1RedactionEvent.length === 1 &&
        d1RedactionEvent[0]?.type === "m.room.redaction" &&
        parsedRedactionContent.redacts === targetSecretEventId &&
        parsedRedactionContent.reason === "Accidental credential exposure",
      `D1 redaction row: ${JSON.stringify(d1RedactionEvent[0])}`,
      d1RedactionEvent[0]
    );

    // 5.6 Non-existent event redaction -> 404 M_NOT_FOUND
    const redactNonExistent = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/redact/$fake_nonexistent_event_id:localhost:8788/txn_fake`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ reason: "Invalid target" }),
      }
    );
    recordResult(
      "Redaction",
      "Redacting non-existent event returns 404 M_NOT_FOUND",
      redactNonExistent.status === 404 && redactNonExistent.json?.errcode === "M_NOT_FOUND",
      `Status: ${redactNonExistent.status}, errcode: ${redactNonExistent.json?.errcode}`,
      redactNonExistent.json,
      redactNonExistent.durationMs
    );

    // 5.7 Unauthorized Redaction: Charlie (PL 0) attempting to redact Alice's event -> 403 M_FORBIDDEN
    const putAliceNote = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.alice.note/k1`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ note: "Alice private note" }),
      }
    );
    const aliceNoteEventId = putAliceNote.json?.event_id;

    const charlieUnauthorizedRedact = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/redact/${encodeURIComponent(aliceNoteEventId)}/txn_charlie_unauth`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${charlie.token}` },
        body: JSON.stringify({ reason: "Unauthorized attempt" }),
      }
    );
    recordResult(
      "Redaction",
      "Regular user (PL 0) attempting to redact another user's event receives 403 M_FORBIDDEN",
      charlieUnauthorizedRedact.status === 403 && charlieUnauthorizedRedact.json?.errcode === "M_FORBIDDEN",
      `Status: ${charlieUnauthorizedRedact.status}, errcode: ${charlieUnauthorizedRedact.json?.errcode}`,
      charlieUnauthorizedRedact.json,
      charlieUnauthorizedRedact.durationMs
    );

    // Verify D1: Alice's note was NOT scrubbed
    const d1AliceNote = queryD1(
      `SELECT content FROM events WHERE event_id = '${aliceNoteEventId}'`
    );
    recordResult(
      "Redaction",
      "Empirical D1 check: unauthorized redaction did NOT scrub the event content",
      d1AliceNote[0]?.content?.includes("Alice private note"),
      `D1 content: ${d1AliceNote[0]?.content}`,
      d1AliceNote[0]
    );

    // 5.8 Moderator Redaction: Bob (PL 50) redacts Alice's note -> 200 OK
    const bobModeratorRedact = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/redact/${encodeURIComponent(aliceNoteEventId)}/txn_bob_mod_redact`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
        body: JSON.stringify({ reason: "Moderator cleanup" }),
      }
    );
    recordResult(
      "Redaction",
      "Moderator (PL 50) CAN redact other user's event (200 OK)",
      bobModeratorRedact.status === 200 && typeof bobModeratorRedact.json?.event_id === "string",
      `Status: ${bobModeratorRedact.status}, event_id: ${bobModeratorRedact.json?.event_id}`,
      bobModeratorRedact.json,
      bobModeratorRedact.durationMs
    );

    // =========================================================================
    // CATEGORY 6: Transaction ID Idempotency (txnId)
    // =========================================================================
    console.log("\n--- Category 6: Transaction ID Idempotency (txnId) ---");

    // 6.1 Retransmitting PUT /redact with IDENTICAL txnId returns IDENTICAL event_id
    const retryTxnRedact = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/redact/${encodeURIComponent(targetSecretEventId)}/${encodeURIComponent(redactTxnId1)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ reason: "Accidental credential exposure (retry)" }),
      }
    );
    recordResult(
      "Idempotency",
      "Idempotent redaction with same txnId returns identical event_id",
      retryTxnRedact.status === 200 && retryTxnRedact.json?.event_id === redactEventId1,
      `Original: ${redactEventId1}, Retry: ${retryTxnRedact.json?.event_id}`,
      retryTxnRedact.json,
      retryTxnRedact.durationMs
    );

    // 6.2 Redaction with DIFFERENT txnId generates a NEW event_id
    const redactTxnId2 = `txn_redact_beta_${runId}`;
    const diffTxnRedact = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/redact/${encodeURIComponent(targetSecretEventId)}/${encodeURIComponent(redactTxnId2)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ reason: "Second redaction with distinct txnId" }),
      }
    );
    const redactEventId2 = diffTxnRedact.json?.event_id;
    recordResult(
      "Idempotency",
      "Redaction with distinct txnId generates new redaction event_id",
      diffTxnRedact.status === 200 && typeof redactEventId2 === "string" && redactEventId2 !== redactEventId1,
      `First: ${redactEventId1}, Second: ${redactEventId2}`,
      diffTxnRedact.json,
      diffTxnRedact.durationMs
    );

    // 6.3 Cross-user txnId isolation: Bob uses identical txnId string as Alice
    // Should NOT collide with Alice's cached result
    const putDaveNote = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.dave.note/k1`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${dave.token}` },
        body: JSON.stringify({ note: "Dave note" }),
      }
    );
    const daveNoteEventId = putDaveNote.json?.event_id;

    const bobCrossUserTxn = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/redact/${encodeURIComponent(daveNoteEventId)}/${encodeURIComponent(redactTxnId1)}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
        body: JSON.stringify({ reason: "Bob using same txn string" }),
      }
    );
    const bobRedactEventId = bobCrossUserTxn.json?.event_id;
    recordResult(
      "Idempotency",
      "Cross-user txnId isolation: different users with identical txnId strings do not share cached response",
      bobCrossUserTxn.status === 200 &&
        typeof bobRedactEventId === "string" &&
        bobRedactEventId !== redactEventId1,
      `Alice event: ${redactEventId1}, Bob event: ${bobRedactEventId}`,
      bobCrossUserTxn.json,
      bobCrossUserTxn.durationMs
    );

    // =========================================================================
    // CATEGORY 7: Adversarial Stress & Edge Cases
    // =========================================================================
    console.log("\n--- Category 7: Adversarial Stress & Edge Cases ---");

    // 7.1 Unicode & complex characters in state keys
    const complexKey = encodeURIComponent("@special:user#with?symbols&emoji🔥");
    const putComplexKey = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.complex.key/${complexKey}`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ val: "Unicode and symbol state key test" }),
      }
    );
    const getComplexKey = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.complex.key/${complexKey}`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Edge-Cases",
      "Unicode and special symbols in state_key survive round-trip store and retrieval",
      putComplexKey.status === 200 &&
        getComplexKey.status === 200 &&
        getComplexKey.json?.val === "Unicode and symbol state key test",
      `PUT: ${putComplexKey.status}, GET: ${getComplexKey.status}`,
      getComplexKey.json,
      getComplexKey.durationMs
    );

    // 7.2 High-frequency rapid state updates (15 sequential updates)
    const rapidStart = performance.now();
    let rapidSuccess = true;
    for (let i = 1; i <= 15; i++) {
      const res = await req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.stress.counter/seq`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
          body: JSON.stringify({ count: i }),
        }
      );
      if (res.status !== 200) {
        rapidSuccess = false;
        break;
      }
    }
    const rapidDuration = Math.round(performance.now() - rapidStart);
    const getRapidFinal = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.stress.counter/seq`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Edge-Cases",
      "High-frequency state updates: 15 rapid sequential PUTs all succeed and GET returns latest count (15)",
      rapidSuccess && getRapidFinal.status === 200 && getRapidFinal.json?.count === 15,
      `Duration: ${rapidDuration}ms, final count: ${getRapidFinal.json?.count}`,
      getRapidFinal.json,
      rapidDuration
    );

    // 7.3 Large state event payload (16KB JSON payload)
    const largeObject: Record<string, string> = {};
    for (let i = 0; i < 200; i++) {
      largeObject[`field_${i}`] = "x".repeat(80);
    }
    const putLargeState = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.large.payload/bulk`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify(largeObject),
      }
    );
    const getLargeState = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.large.payload/bulk`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Edge-Cases",
      "Large state payload (~16KB) successfully stored and retrieved without truncation",
      putLargeState.status === 200 &&
        getLargeState.status === 200 &&
        getLargeState.json?.field_199 === "x".repeat(80),
      `PUT: ${putLargeState.status}, GET: ${getLargeState.status}`,
      null,
      getLargeState.durationMs
    );

    // 7.4 Double-decoding challenge on stateKey: stateKey containing percent sign '%25'
    // URL-encoded '%25' translates to '%'. Does decodeURIComponent throw URIError?
    const putPercentKey = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.discount/percent%25`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ rate: "25%" }),
      }
    );
    // If it threw an unhandled URIError, status will be 500
    recordResult(
      "Edge-Cases",
      "PUT /state with encoded percent ('%25') does not trigger unhandled 500 URIError",
      putPercentKey.status !== 500,
      `Status: ${putPercentKey.status} (500 indicates unhandled URIError crash)`,
      putPercentKey.json || putPercentKey.text,
      putPercentKey.durationMs
    );

    const getPercentKey = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.custom.discount/percent%25`,
      {
        headers: { Authorization: `Bearer ${alice.token}` },
      }
    );
    recordResult(
      "Edge-Cases",
      "GET /state with encoded percent ('%25') does not trigger unhandled 500 URIError",
      getPercentKey.status !== 500,
      `Status: ${getPercentKey.status} (500 indicates unhandled URIError crash)`,
      getPercentKey.json || getPercentKey.text,
      getPercentKey.durationMs
    );

    // 7.5 Concurrent Redactions with identical txnId
    const targetConcurRes = await req(
      `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/state/org.concur.test/k1`,
      {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
        body: JSON.stringify({ data: "concur" }),
      }
    );
    const concurTargetEvId = targetConcurRes.json?.event_id;
    const concurTxn = `txn_concur_${runId}`;

    const concurPromises = Array.from({ length: 5 }).map(() =>
      req(
        `/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/redact/${encodeURIComponent(concurTargetEvId)}/${encodeURIComponent(concurTxn)}`,
        {
          method: "PUT",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
          body: JSON.stringify({ reason: "Concurrent race test" }),
        }
      )
    );
    const concurResults = await Promise.all(concurPromises);
    const allConcur200 = concurResults.every((r) => r.status === 200);
    const concurEventIds = concurResults.map((r) => r.json?.event_id).filter(Boolean);
    const allSameEventId = concurEventIds.every((id) => id === concurEventIds[0]);

    recordResult(
      "Edge-Cases",
      "Concurrent redactions (5 parallel PUTs) with identical txnId all return 200 and identical event_id",
      allConcur200 && allSameEventId && concurEventIds.length === 5,
      `Statuses: ${concurResults.map((r) => r.status).join(",")}, event_ids count distinct: ${new Set(concurEventIds).size}`,
      concurEventIds
    );

  } catch (err: any) {
    console.error("[FATAL ERROR] Unexpected exception during test execution:", err);
    recordResult("Fatal", "Unexpected exception during test run", false, err.stack || String(err));
  } finally {
    stopServer();
  }

  // ---------------------------------------------------------------------------
  // Summary & Verdict
  // ---------------------------------------------------------------------------
  const totalDuration = Math.round((Date.now() - startTime) / 1000);
  console.log("\n================================================================================");
  console.log(" EMPIRICAL ADVERSARIAL TEST SUMMARY: MILESTONE 3 ROOM STATE & REDACTION");
  console.log("================================================================================");
  console.log(` Total Assertions Executed : ${totalExecuted}`);
  console.log(` Passed                    : ${totalPassed}`);
  console.log(` Failed                    : ${totalFailed}`);
  console.log(` Total Duration            : ${totalDuration}s`);
  console.log("--------------------------------------------------------------------------------");

  const verdict = totalFailed === 0 ? "APPROVE" : "CHALLENGE_FAILED";
  console.log(` VERDICT: ${verdict}`);
  console.log("================================================================================\n");

  if (totalFailed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Unhandled error in main:", err);
  process.exit(1);
});
