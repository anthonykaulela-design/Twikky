# Twikky Full Server Code

## Quick Start (Render / Local)
1. Install dependencies: `npm install`
2. Set environment variables:
   - `PORT` (Render sets `10000`)
   - `JWT_SECRET`
   - `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, `DB_SSL=true` (for TiDB Cloud)
   - `ADMIN_EMAIL=Admin`
   - `ADMIN_PASSWORD=Admin`
3. Start: `npm start`

## Key Fixes & Endpoints Included
- **Fixes 500 errors:** `GET /api/recommendations/pymk` and `POST /api/groups` (transactional group + admin membership creation).
- **Site Admin:** Auto-seeded `Admin` / `Admin` account with `/api/admin/overview`, `/api/admin/users`, `/api/admin/posts/:postId`, `/api/admin/reports`, `/api/admin/config`.
- **Pages:** `/api/pages`, `/api/pages/:pageId/follow`, plus `X-Act-As-Page-Id` header support to post as a page.
- **Groups:** Invites (`invited` -> `accept-invite` -> `pending_approval`), `admin`/`moderator`/`member` roles, post sharing, member/post removal, and reporting.
- **Messaging & Calls:** Group chats (`/api/chats/groups`), E2E ciphertext/IV fields, conversation search (`/api/chats/threads/:threadId/search`), voice/video call signaling (`/api/calls`), and non-blocking media uploads (`/api/upload`).
- **Stories:** 24-hour TTL (`expires_at`) and owner-only `/api/stories/:storyId/viewers`.
