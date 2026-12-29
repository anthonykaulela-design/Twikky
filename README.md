# Twikky Full-Stack Bundle (Server + Frontend Index + MySQL Schema)

## Contents
- `server.js` — Express + WebSocket server (typing chime, WebRTC call signaling, group chats, Range media streaming, all `/api/*` routes)
- `frontend/index.html` — Facebook-style frontend with Pages switcher, E2EE helpers, Group Chats, and Site Admin dashboard
- `routes/` — Modular API routes (`auth`, `users`, `friends`, `follows`, `blocks`, `posts`, `reactions`, `stories`, `groups`, `groupChats`, `pages`, `reports`, `messages`, `presence`, `recommendations`, `search`, `upload`, `admin`)
- `sql/schema.sql` — MySQL / TiDB Cloud schema

## Quick Start
1. Import `sql/schema.sql` into your MySQL / TiDB Cloud database.
2. Configure `.env` with `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, and `JWT_SECRET`.
3. Run `npm install` (or use existing `node_modules`), then `npm start`.
4. Site Admin login: email `Admin`, password `Admin`.
