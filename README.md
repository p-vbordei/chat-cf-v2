# chat-cf-v2

A high-performance **serverless Matrix homeserver** running on **Cloudflare Workers** — implementing the Matrix Client-Server API v1.9+ for standard Matrix clients (**Cinny** on desktop/web, **FluffyChat** on mobile) with **sub-5ms RPC message wake-up** and **WebRTC P2P** audio/video calling support.

---

## Architecture

Instead of busy-polling D1 inside `/sync`, `chat-cf-v2` suspends long-poll connections in memory inside a per-user **Cloudflare Durable Object (`UserSyncDO`)**:

```ts
const userDO = env.USER_SYNC.get(env.USER_SYNC.idFromName(userId));
return await userDO.waitForEvents(since, timeout); // Suspended promise in RAM
```

When a user sends a message or typing indicator (`PUT /send` or `PUT /typing`), the Worker fans out an instant RPC notification (`notifyNewSeq`) to each room member's `UserSyncDO`:

- **Zero busy-polling:** Idle `/sync` clients consume zero D1 queries and zero active CPU.
- **Instant RPC fan-out:** Measured wake-up latency is ~1ms.
- **Covering D1 indexes:** `migrations/0001_performance_idx.sql` adds composite indexes (`idx_events_room_seq`, `idx_events_seq`, `idx_room_members_user_room`).
- **KV transaction idempotency:** Deduplicates send transactions via `txn:${userId}:${txnId}`.
- **Native R2 media storage:** Binary images and attachments (`mxc://`) stored directly in Cloudflare R2.
- **WebRTC TURN credentials:** `GET /_matrix/client/v3/voip/turnServer` issues short-lived HMAC-SHA1 credentials (IETF TURN REST spec).

## Tech Stack

- **Cloudflare Workers** — Matrix Client-Server API v1.9+ routing
- **Durable Objects (`UserSyncDO`)** — Ephemeral real-time sync state, typing indicators, instant wake-up
- **Cloudflare D1 (SQLite)** — Rooms, memberships, events, aliases
- **Workers KV** — Session tokens, idempotency keys, account data
- **Cloudflare R2** — Streaming binary media storage (`mxc://`)

## Quick Start

### 1. Configure Cloudflare Bindings

Edit `wrangler.jsonc` and replace the placeholder D1 `database_id`, KV `id`, `SERVER_NAME`, `MAIL_API_URL`, and `TURN_SHARED_SECRET` with your own Cloudflare resources.

### 2. Install & Typecheck

```bash
npm install
npm run build      # tsc --noEmit
```

### 3. Local Development

```bash
npm run db:migrate # Apply SQLite migrations locally
npm run dev        # Start local server on http://localhost:8788
```

### 4. End-to-End Tests

```bash
npm test           # Runs E2E suite against local wrangler dev
```

### 5. Deploy

```bash
npx wrangler deploy --dry-run
npm run db:migrate:remote
npm run deploy
```

## Connecting Clients

- **Cinny (Web / Desktop):** Point the homeserver URL to your deployed Worker domain (e.g. `https://matrix.example.com`).
- **FluffyChat (iOS / Android):** Tap *Change server* on login and enter your homeserver domain (e.g. `matrix.example.com`).

## License

[MIT](LICENSE)
