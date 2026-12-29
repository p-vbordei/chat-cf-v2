/**
 * scripts/challenger-m4-stress.ts
 * 
 * Deep Empirical Stress Harness for Milestone 4:
 * 1. State event rejection: /send/ returns 400 M_BAD_STATE, malformed JSON returns 400 M_BAD_JSON
 * 2. Idempotent send: repeated PUT with identical txnId returns identical event_id AND creates zero duplicate events
 * 3. Non-member access rejection: non-joined user attempting to send message or view events receives 403 M_FORBIDDEN
 * 4. Timeline pagination: backward (dir=b) and forward (dir=f) pagination return chunks and stream tokens
 * 5. Negative limit clamping: negative limits (-1, -100) do not crash and return <= 1 events
 * 6. Single event fetch: existing returns full content & room_id, non-existent returns 404 M_NOT_FOUND, cross-room returns 404
 */

import { spawn, type ChildProcess } from "node:child_process";
import process from "node:process";

const TEST_URL = "http://127.0.0.1:8788";
let serverProcess: ChildProcess | null = null;
let passed = 0;
let failed = 0;

function assert(condition: boolean, name: string, details?: string) {
  if (condition) {
    passed++;
    console.log(`  ✅ [PASS] ${name}`);
  } else {
    failed++;
    console.error(`  ❌ [FAIL] ${name}${details ? ` -> ${details}` : ""}`);
  }
}

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function api(path: string, options: RequestInit = {}): Promise<{ status: number; text: string; json: any }> {
  const url = `${TEST_URL}${path}`;
  try {
    const res = await fetch(url, options);
    const text = await res.text();
    let json: any = null;
    try { json = JSON.parse(text); } catch {}
    return { status: res.status, text, json };
  } catch (err: any) {
    return { status: 0, text: String(err), json: null };
  }
}

async function startServer(): Promise<void> {
  console.log(`[Lifecycle] Spawning local server on ${TEST_URL}...`);
  serverProcess = spawn(
    "npx",
    ["wrangler", "dev", "--port", "8788", "--ip", "127.0.0.1", "--var", "ALLOW_OPEN_REGISTRATION:true", "--var", "SERVER_NAME:localhost:8788"],
    { stdio: "pipe", shell: true }
  );

  for (let i = 0; i < 40; i++) {
    await sleep(500);
    const check = await api("/_matrix/client/versions");
    if (check.status === 200) {
      console.log(`[Lifecycle] Server is healthy at ${TEST_URL}`);
      return;
    }
  }
  throw new Error(`Server failed to start at ${TEST_URL}`);
}

async function stopServer(): Promise<void> {
  if (serverProcess) {
    serverProcess.kill("SIGTERM");
    await sleep(800);
    if (!serverProcess.killed) serverProcess.kill("SIGKILL");
    serverProcess = null;
  }
}

async function run() {
  await startServer();
  try {
    const runId = Math.random().toString(36).substring(2, 9);

    // Register User 1 (Alice)
    const regAlice = await api("/_matrix/client/v3/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: `alice_${runId}`, password: `Pass_${runId}!` }),
    });
    const aliceToken = regAlice.json?.access_token;
    const aliceId = regAlice.json?.user_id;

    // Register User 2 (Bob)
    const regBob = await api("/_matrix/client/v3/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: `bob_${runId}`, password: `Pass_${runId}!` }),
    });
    const bobToken = regBob.json?.access_token;
    const bobId = regBob.json?.user_id;

    // Register User 3 (Eve - Non-member / Outsider)
    const regEve = await api("/_matrix/client/v3/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: `eve_${runId}`, password: `Pass_${runId}!` }),
    });
    const eveToken = regEve.json?.access_token;
    const eveId = regEve.json?.user_id;

    // Create Private (Invite-Only) Room
    const crPrivate = await api("/_matrix/client/v3/createRoom", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ preset: "private_chat", name: "Alice Secret Room" }),
    });
    const privateRoomId = crPrivate.json?.room_id;

    // Create Public Room
    const crPublic = await api("/_matrix/client/v3/createRoom", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ preset: "public_chat", name: "Alice Public Room" }),
    });
    const publicRoomId = crPublic.json?.room_id;

    console.log("\n--- TEST 1: State Event Rejection & Bad JSON ---");
    // 1a. State event rejection via /send/ returns 400 M_BAD_STATE
    const stateInSend = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.room.name/txn_state_fail`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ name: "Hacked Room Name" }),
    });
    assert(
      stateInSend.status === 400 && stateInSend.json?.errcode === "M_BAD_STATE",
      "Sending state event 'm.room.name' to /send returns 400 M_BAD_STATE",
      `Got status ${stateInSend.status}, body: ${stateInSend.text}`
    );

    // 1b. State event m.room.topic rejection via /send/
    const topicInSend = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.room.topic/txn_topic_fail`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ topic: "Hacked Topic" }),
    });
    assert(
      topicInSend.status === 400 && topicInSend.json?.errcode === "M_BAD_STATE",
      "Sending state event 'm.room.topic' to /send returns 400 M_BAD_STATE"
    );

    // 1c. Malformed JSON sent to /send/ returns 400 M_BAD_JSON
    const malformedJsonSend = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.room.message/txn_malformed_json`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: "{ unquoted_bad_json: true, ",
    });
    assert(
      malformedJsonSend.status === 400 && malformedJsonSend.json?.errcode === "M_BAD_JSON",
      "Sending malformed JSON to /send returns 400 M_BAD_JSON",
      `Got status ${malformedJsonSend.status}, body: ${malformedJsonSend.text}`
    );

    console.log("\n--- TEST 2: Idempotent Send & Zero Duplicate Creation ---");
    const txnIdempotent = `txn_idempotent_${runId}`;
    // First PUT
    const sendRes1 = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.room.message/${txnIdempotent}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ msgtype: "m.text", body: "Unique Idempotency Payload" }),
    });
    assert(sendRes1.status === 200 && typeof sendRes1.json?.event_id === "string", "First message send succeeds with event_id");
    const firstEventId = sendRes1.json?.event_id;

    // Repeated PUT with identical txnId and same payload
    const sendRes2 = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.room.message/${txnIdempotent}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ msgtype: "m.text", body: "Unique Idempotency Payload" }),
    });
    assert(
      sendRes2.status === 200 && sendRes2.json?.event_id === firstEventId,
      "Repeated send with identical txnId returns identical event_id",
      `Expected ${firstEventId}, got ${sendRes2.json?.event_id}`
    );

    // Repeated PUT with identical txnId but DIFFERENT payload (must return cached event_id without inserting new event)
    const sendRes3 = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.room.message/${txnIdempotent}`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
      body: JSON.stringify({ msgtype: "m.text", body: "Different Payload Same Txn" }),
    });
    assert(
      sendRes3.status === 200 && sendRes3.json?.event_id === firstEventId,
      "Repeated send with same txnId returns cached event_id even if body differed"
    );

    // Verify timeline has EXACTLY ONE instance of this event (no duplicate event insertion)
    const timelineCheck = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/messages?dir=b&limit=50`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    const matchedEvents = timelineCheck.json?.chunk?.filter((e: any) => e.event_id === firstEventId) || [];
    assert(
      matchedEvents.length === 1,
      `Idempotent send created exactly 1 event in the database (found ${matchedEvents.length})`,
      `Found count: ${matchedEvents.length}`
    );

    console.log("\n--- TEST 3: Non-Member Access Rejection (403 M_FORBIDDEN) ---");
    // Eve is not joined to privateRoomId
    // 3a. Eve sends message to private room -> 403 M_FORBIDDEN
    const eveSend = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/send/m.room.message/txn_eve_intrude`, {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${eveToken}` },
      body: JSON.stringify({ msgtype: "m.text", body: "Eve intrusion" }),
    });
    assert(
      eveSend.status === 403 && eveSend.json?.errcode === "M_FORBIDDEN",
      "Non-member attempting to send message receives 403 M_FORBIDDEN",
      `Got ${eveSend.status}: ${eveSend.text}`
    );

    // 3b. Eve fetches single event in private room -> 403 M_FORBIDDEN
    const eveGetEvent = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/event/${encodeURIComponent(firstEventId)}`, {
      headers: { Authorization: `Bearer ${eveToken}` },
    });
    assert(
      eveGetEvent.status === 403 && eveGetEvent.json?.errcode === "M_FORBIDDEN",
      "Non-member attempting to fetch single event in private room receives 403 M_FORBIDDEN",
      `Got ${eveGetEvent.status}: ${eveGetEvent.text}`
    );

    // 3c. Eve fetches messages timeline in private room -> 403 M_FORBIDDEN
    const eveGetMessages = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/messages?dir=b&limit=10`, {
      headers: { Authorization: `Bearer ${eveToken}` },
    });
    assert(
      eveGetMessages.status === 403 && eveGetMessages.json?.errcode === "M_FORBIDDEN",
      "Non-member attempting to fetch messages in private room receives 403 M_FORBIDDEN",
      `Got ${eveGetMessages.status}: ${eveGetMessages.text}`
    );

    console.log("\n--- TEST 4: Timeline Pagination (dir=b and dir=f) ---");
    // Send 5 sequenced messages to public room
    const sentEventIds: string[] = [];
    for (let i = 1; i <= 5; i++) {
      const s = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/send/m.room.message/seq_msg_${i}_${runId}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${aliceToken}` },
        body: JSON.stringify({ msgtype: "m.text", body: `Message Number ${i}` }),
      });
      sentEventIds.push(s.json?.event_id);
    }

    // 4a. Backward pagination (dir=b)
    const msgsB = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=b&limit=3`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert(
      msgsB.status === 200 &&
      Array.isArray(msgsB.json?.chunk) &&
      msgsB.json.chunk.length === 3 &&
      typeof msgsB.json?.start === "string" &&
      typeof msgsB.json?.end === "string",
      "Backward pagination (dir=b&limit=3) returns chunk of 3 events with start & end tokens",
      `Got count: ${msgsB.json?.chunk?.length}, start: ${msgsB.json?.start}, end: ${msgsB.json?.end}`
    );

    // 4b. Forward pagination (dir=f) from s0
    const msgsF = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=f&from=s0&limit=4`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert(
      msgsF.status === 200 &&
      Array.isArray(msgsF.json?.chunk) &&
      typeof msgsF.json?.start === "string" &&
      typeof msgsF.json?.end === "string",
      "Forward pagination (dir=f&from=s0&limit=4) returns chunk and start & end tokens"
    );

    console.log("\n--- TEST 5: Negative Limit Clamping ---");
    // 5a. limit=-1
    const neg1 = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=b&limit=-1`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert(
      neg1.status === 200 && Array.isArray(neg1.json?.chunk) && neg1.json.chunk.length <= 1,
      "Negative limit (limit=-1) does not crash and returns chunk with <= 1 events",
      `Got status ${neg1.status}, count: ${neg1.json?.chunk?.length}`
    );

    // 5b. limit=-100
    const neg100 = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=b&limit=-100`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert(
      neg100.status === 200 && Array.isArray(neg100.json?.chunk) && neg100.json.chunk.length <= 1,
      "Negative limit (limit=-100) does not crash and returns chunk with <= 1 events",
      `Got status ${neg100.status}, count: ${neg100.json?.chunk?.length}`
    );

    // 5c. limit=0 returns empty chunk
    const limit0 = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/messages?dir=b&limit=0`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert(
      limit0.status === 200 && Array.isArray(limit0.json?.chunk) && limit0.json.chunk.length === 0,
      "Zero limit (limit=0) returns empty chunk",
      `Got status ${limit0.status}, count: ${limit0.json?.chunk?.length}`
    );

    console.log("\n--- TEST 6: Single Event Fetching ---");
    const targetEventId = sentEventIds[2]; // Message 3
    // 6a. Existing event fetch
    const getEv = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/event/${encodeURIComponent(targetEventId)}`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert(
      getEv.status === 200 &&
      getEv.json?.event_id === targetEventId &&
      getEv.json?.room_id === publicRoomId &&
      getEv.json?.content?.body === "Message Number 3",
      "GET /event/{eventId} returns 200 with full content and matching room_id",
      `Got ${getEv.status}: ${JSON.stringify(getEv.json)}`
    );

    // 6b. Non-existent event fetch -> 404 M_NOT_FOUND
    const missingEv = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(publicRoomId)}/event/$totally_fake_event_id:localhost:8788`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert(
      missingEv.status === 404 && missingEv.json?.errcode === "M_NOT_FOUND",
      "GET /event/{eventId} with non-existent event returns 404 M_NOT_FOUND",
      `Got ${missingEv.status}: ${missingEv.text}`
    );

    // 6c. Event from Room A queried on Room B -> 404 M_NOT_FOUND (Event scoping per room)
    const crossRoomEv = await api(`/_matrix/client/v3/rooms/${encodeURIComponent(privateRoomId)}/event/${encodeURIComponent(targetEventId)}`, {
      headers: { Authorization: `Bearer ${aliceToken}` },
    });
    assert(
      crossRoomEv.status === 404 && crossRoomEv.json?.errcode === "M_NOT_FOUND",
      "Querying event from different room returns 404 M_NOT_FOUND (room scoping)",
      `Got ${crossRoomEv.status}: ${crossRoomEv.text}`
    );

  } finally {
    await stopServer();
  }

  console.log("\n================================================================================");
  console.log(` RESULTS: ${passed} Passed, ${failed} Failed`);
  console.log("================================================================================");

  if (failed > 0) {
    process.exit(1);
  }
}

run().catch((err) => {
  console.error("Runner crash:", err);
  if (serverProcess) serverProcess.kill("SIGKILL");
  process.exit(1);
});
