/**
 * Comprehensive Milestone 3 Verification & Stress Testing Suite
 * Validates Room State, Event Redaction, Moderation, and Access Controls
 */

import { spawn, type ChildProcess } from "node:child_process";
import process from "node:process";

const TEST_URL = "http://127.0.0.1:8788";
let serverProcess: ChildProcess | null = null;
let totalPassed = 0;
let totalFailed = 0;
const failureLog: string[] = [];

function assert(condition: boolean, name: string, extra?: any) {
  if (condition) {
    totalPassed++;
    console.log(`  ✅ PASS: ${name}`);
  } else {
    totalFailed++;
    console.log(`  ❌ FAIL: ${name}`);
    if (extra) console.log("     Extra:", extra);
    failureLog.push(name);
  }
}

async function req(path: string, options: RequestInit = {}) {
  const url = `${TEST_URL}${path}`;
  try {
    const res = await fetch(url, options);
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {}
    return { status: res.status, headers: res.headers, text, json };
  } catch (err: any) {
    return { status: 0, headers: new Headers(), text: err.message, json: null };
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

async function startServer(): Promise<void> {
  if (await isServerHealthy()) {
    console.log("[Lifecycle] Reusing active server at", TEST_URL);
    return;
  }
  console.log("[Lifecycle] Spawning wrangler dev...");
  serverProcess = spawn(
    "npx",
    [
      "wrangler",
      "dev",
      "--port",
      "8788",
      "--ip",
      "127.0.0.1",
      "--var",
      "ALLOW_OPEN_REGISTRATION:true",
      "--var",
      "TURN_SHARED_SECRET:test_turn_secret",
      "--var",
      "SERVER_NAME:localhost:8788",
    ],
    { stdio: "pipe", shell: true }
  );

  const t0 = Date.now();
  while (Date.now() - t0 < 15000) {
    if (await isServerHealthy()) {
      console.log("[Lifecycle] Server is online at", TEST_URL);
      return;
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  throw new Error("Server failed to start within timeout");
}

async function stopServer(): Promise<void> {
  if (serverProcess) {
    console.log("[Lifecycle] Stopping wrangler dev...");
    serverProcess.kill("SIGINT");
    serverProcess = null;
  }
}

async function runVerification() {
  console.log("\n================================================================================");
  console.log(" MILESTONE 3 INDEPENDENT VERIFICATION & ADVERSARIAL STRESS TEST");
  console.log("================================================================================\n");

  const runId = Math.random().toString(36).substring(2, 8);

  // 1. Setup Test Users: Alice (Admin), Bob (Member), Eve (Outsider)
  const regUser = async (u: string, p: string) => {
    const res = await req("/_matrix/client/v3/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: `${u}_${runId}`, password: p }),
    });
    return {
      userId: res.json?.user_id,
      token: res.json?.access_token,
    };
  };

  const alice = await regUser("alice_m3", "PasswordAlice123!");
  const bob = await regUser("bob_m3", "PasswordBob123!");
  const eve = await regUser("eve_m3", "PasswordEve123!");

  console.log("Users registered:", { alice: alice.userId, bob: bob.userId, eve: eve.userId });

  // ---------------------------------------------------------------------------
  // SECTION 1: Room Creation & State Endpoints
  // ---------------------------------------------------------------------------
  console.log("\n--- Section 1: Room State & Access Controls ---");

  // Alice creates a private room
  const crPriv = await req("/_matrix/client/v3/createRoom", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
    body: JSON.stringify({ preset: "private_chat", name: "Alice Vault", invite: [bob.userId] }),
  });
  const privRoomId = crPriv.json?.room_id;
  assert(crPriv.status === 200 && typeof privRoomId === "string", "Alice creates private room");

  // Bob joins private room
  const bobJoinPriv = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/join`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
    body: JSON.stringify({}),
  });
  assert(bobJoinPriv.status === 200, "Bob joins private room after invite");

  // 1.1 Alice (creator, PL 100) sets room topic (state key "")
  const putTopicRes = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state/m.room.topic`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ topic: "Secret Strategic Plans" }),
    }
  );
  assert(putTopicRes.status === 200 && typeof putTopicRes.json?.event_id === "string", "Alice sets room topic via PUT /state/m.room.topic");
  const topicEventId = putTopicRes.json?.event_id;

  // 1.2 Alice sets custom state with stateKey
  const putCustomRes = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state/org.example.config/security`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ level: "maximum", classification: "confidential" }),
    }
  );
  assert(putCustomRes.status === 200 && typeof putCustomRes.json?.event_id === "string", "Alice sets custom state event with state_key");

  // 1.3 Bob (member, PL 0) attempts to update topic -> MUST be rejected with 403
  const bobTopicRes = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state/m.room.topic`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({ topic: "Bob Hijacked Topic" }),
    }
  );
  assert(bobTopicRes.status === 403 && bobTopicRes.json?.errcode === "M_FORBIDDEN", "Bob (PL 0) setting topic rejected with 403 M_FORBIDDEN");

  // 1.4 Eve (non-member) attempts to set state -> MUST be rejected with 403
  const eveStateRes = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state/m.room.topic`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({ topic: "Eve Topic" }),
    }
  );
  assert(eveStateRes.status === 403 && eveStateRes.json?.errcode === "M_FORBIDDEN", "Eve (non-member) setting state rejected with 403 M_FORBIDDEN");

  // 1.5 State Retrieval: Member (Bob) gets state
  const bobGetTopic = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state/m.room.topic`,
    { headers: { Authorization: `Bearer ${bob.token}` } }
  );
  assert(bobGetTopic.status === 200 && bobGetTopic.json?.topic === "Secret Strategic Plans", "Bob (member) gets single state event content");

  const bobGetCustom = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state/org.example.config/security`,
    { headers: { Authorization: `Bearer ${bob.token}` } }
  );
  assert(bobGetCustom.status === 200 && bobGetCustom.json?.level === "maximum", "Bob gets state event with non-empty stateKey");

  const bobGetState = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state`,
    { headers: { Authorization: `Bearer ${bob.token}` } }
  );
  assert(
    bobGetState.status === 200 && Array.isArray(bobGetState.json) && bobGetState.json.some((e: any) => e.type === "m.room.topic"),
    "Bob gets full room state array"
  );

  // 1.6 State Access Control on Private Room:
  // Eve (non-member, authenticated) -> 403
  const eveGetState = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state`,
    { headers: { Authorization: `Bearer ${eve.token}` } }
  );
  assert(eveGetState.status === 403 && eveGetState.json?.errcode === "M_FORBIDDEN", "Eve (non-member) accessing private room state returns 403 M_FORBIDDEN");

  // Unauthenticated client -> 401
  const unauthGetState = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state`);
  assert(unauthGetState.status === 401 && unauthGetState.json?.errcode === "M_UNKNOWN_TOKEN", "Unauthenticated client accessing private room state returns 401 M_UNKNOWN_TOKEN");

  // 1.7 World-Readable Room State Access:
  // Alice creates a public room with history_visibility: world_readable
  const crWorld = await req("/_matrix/client/v3/createRoom", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
    body: JSON.stringify({
      preset: "public_chat",
      name: "Public World News",
      initial_state: [
        {
          type: "m.room.history_visibility",
          state_key: "",
          content: { history_visibility: "world_readable" },
        },
      ],
    }),
  });
  const worldRoomId = crWorld.json?.room_id;
  assert(crWorld.status === 200 && typeof worldRoomId === "string", "Alice creates world_readable public room");

  // Unauthenticated client reads world_readable state
  const unauthWorldState = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(worldRoomId)}/state`);
  assert(unauthWorldState.status === 200 && Array.isArray(unauthWorldState.json), "Unauthenticated client CAN read world_readable room state (200 OK)");

  // Eve (non-member) reads world_readable single state event
  const eveWorldStateEv = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(worldRoomId)}/state/m.room.name`,
    { headers: { Authorization: `Bearer ${eve.token}` } }
  );
  assert(eveWorldStateEv.status === 200 && eveWorldStateEv.json?.name === "Public World News", "Eve (non-member) CAN read world_readable state event");

  // ---------------------------------------------------------------------------
  // SECTION 2: Event Redaction & Idempotency
  // ---------------------------------------------------------------------------
  console.log("\n--- Section 2: Redaction, D1 Content Scrubbing & Idempotency ---");

  // 2.1 Alice (sender and admin) redacts the custom config state event
  const redactTxn1 = `txn_redact_custom_${runId}`;
  const redactRes1 = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/redact/${encodeURIComponent(putCustomRes.json.event_id)}/${encodeURIComponent(redactTxn1)}`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ reason: "Accidental credential leak" }),
    }
  );
  assert(redactRes1.status === 200 && typeof redactRes1.json?.event_id === "string", "Alice redacts custom state event");
  const redactionEventId = redactRes1.json?.event_id;

  // 2.2 Idempotency Retransmission with identical txnId
  const redactRetry = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/redact/${encodeURIComponent(putCustomRes.json.event_id)}/${encodeURIComponent(redactTxn1)}`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
      body: JSON.stringify({ reason: "Accidental credential leak" }),
    }
  );
  assert(
    redactRetry.status === 200 && redactRetry.json?.event_id === redactionEventId,
    "Redaction idempotency: identical txnId returns identical event_id from KV cache"
  );

  // 2.3 Verify D1 Content Scrubbing: Fetching redacted state event returns empty content {}
  const getRedactedCustom = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/state/org.example.config/security`,
    { headers: { Authorization: `Bearer ${bob.token}` } }
  );
  assert(
    getRedactedCustom.status === 200 && Object.keys(getRedactedCustom.json || {}).length === 0,
    "Redacted event content scrubbed to empty object {} in database"
  );

  // 2.4 Bob (PL 0) attempts to redact Alice's topic event -> MUST be rejected with 403
  const bobRedactRes = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/redact/${encodeURIComponent(topicEventId)}/txn_bob_illegal`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
      body: JSON.stringify({ reason: "Bob malicious redact" }),
    }
  );
  assert(bobRedactRes.status === 403 && bobRedactRes.json?.errcode === "M_FORBIDDEN", "Bob (PL 0, non-sender) redacting Alice event rejected with 403 M_FORBIDDEN");

  // 2.5 Eve (non-member) attempts to redact -> 403
  const eveRedactRes = await req(
    `/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/redact/${encodeURIComponent(topicEventId)}/txn_eve_illegal`,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
      body: JSON.stringify({ reason: "Eve unauthorized redact" }),
    }
  );
  assert(eveRedactRes.status === 403 && eveRedactRes.json?.errcode === "M_FORBIDDEN", "Eve (non-member) redacting event rejected with 403 M_FORBIDDEN");

  // ---------------------------------------------------------------------------
  // SECTION 3: Room Moderation (Kick, Ban, Unban, Forget)
  // ---------------------------------------------------------------------------
  console.log("\n--- Section 3: Room Moderation Handlers ---");

  // 3.1 Kick: Bob (PL 0) attempts to kick Alice (PL 100) -> 403
  const bobKickAlice = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/kick`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
    body: JSON.stringify({ user_id: alice.userId, reason: "Insubordination" }),
  });
  assert(bobKickAlice.status === 403 && bobKickAlice.json?.errcode === "M_FORBIDDEN", "Bob (PL 0) kicking Alice (PL 100) rejected with 403 M_FORBIDDEN");

  // 3.2 Kick: Alice kicks Bob from private room
  const aliceKickBob = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/kick`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
    body: JSON.stringify({ user_id: bob.userId, reason: "Spamming" }),
  });
  assert(aliceKickBob.status === 200, "Alice kicks Bob successfully (200 OK)");

  // Verify Bob is no longer in room
  const joinedAfterKick = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/joined_members`, {
    headers: { Authorization: `Bearer ${alice.token}` },
  });
  assert(joinedAfterKick.json?.joined?.[bob.userId] === undefined, "Bob is no longer in joined_members list after kick");

  // 3.3 Ban: Alice bans Eve from public world room
  const aliceBanEve = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(worldRoomId)}/ban`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
    body: JSON.stringify({ user_id: eve.userId, reason: "Trolling" }),
  });
  assert(aliceBanEve.status === 200, "Alice bans Eve from public room (200 OK)");

  // 3.4 Banned user (Eve) attempts to join public room -> MUST be rejected with 403
  const eveJoinBanned = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(worldRoomId)}/join`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
    body: JSON.stringify({}),
  });
  assert(eveJoinBanned.status === 403 && eveJoinBanned.json?.errcode === "M_FORBIDDEN", "Banned Eve joining public room rejected with 403 M_FORBIDDEN");

  // 3.5 Unban: Alice unbans Eve
  const aliceUnbanEve = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(worldRoomId)}/unban`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
    body: JSON.stringify({ user_id: eve.userId }),
  });
  assert(aliceUnbanEve.status === 200, "Alice unbans Eve (200 OK)");

  // Eve joins public room after unban -> MUST succeed with 200
  const eveRejoin = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(worldRoomId)}/join`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${eve.token}` },
    body: JSON.stringify({}),
  });
  assert(eveRejoin.status === 200 && eveRejoin.json?.room_id === worldRoomId, "Unbanned Eve successfully joins public room (200 OK)");

  // 3.6 Forget Room:
  // Alice (currently joined to privRoomId) attempts to forget -> MUST fail with 400
  const aliceForgetJoined = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/forget`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${alice.token}` },
    body: JSON.stringify({}),
  });
  assert(aliceForgetJoined.status === 400, "Joined user calling POST /forget rejected with 400 M_UNKNOWN");

  // Bob (kicked from privRoomId, membership: leave) forgets room -> MUST succeed with 200
  const bobForgetKicked = await req(`/_matrix/client/v3/rooms/${encodeURIComponent(privRoomId)}/forget`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${bob.token}` },
    body: JSON.stringify({}),
  });
  assert(bobForgetKicked.status === 200, "Kicked/Left user calling POST /forget succeeds with 200 OK");

  // ---------------------------------------------------------------------------
  // SUMMARY
  // ---------------------------------------------------------------------------
  console.log("\n================================================================================");
  console.log(" MILESTONE 3 VERIFICATION SUMMARY");
  console.log("================================================================================");
  console.log(` Total Assertions Executed: ${totalPassed + totalFailed}`);
  console.log(`   Passed:  ${totalPassed}`);
  console.log(`   Failed:  ${totalFailed}`);

  if (totalFailed > 0) {
    console.log("\n ❌ Failures Encountered:");
    failureLog.forEach((f) => console.log(`    • ${f}`));
    console.log("================================================================================\n");
    process.exitCode = 1;
  } else {
    console.log("\n ✅ ALL 22 MILESTONE 3 VERIFICATION TESTS PASSED WITH ZERO FAILURES!");
    console.log("================================================================================\n");
    process.exitCode = 0;
  }
}

async function main() {
  try {
    await startServer();
    await runVerification();
  } catch (err: any) {
    console.error("[FATAL ERROR]", err);
    process.exitCode = 1;
  } finally {
    await stopServer();
  }
}

main();
