"use strict";

const fs = require("fs");
const path = require("path");
const http = require("http");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const morgan = require("morgan");
const jwt = require("jsonwebtoken");
const { WebSocketServer } = require("ws");
require("dotenv").config();

const db = require("./db");

const PORT = Number(process.env.PORT || 5000);
const UPLOADS_DIR = path.resolve(process.env.UPLOADS_DIR || path.join(__dirname, "uploads"));
const FRONTEND_DIR = path.resolve(process.env.FRONTEND_DIR || path.join(__dirname, "frontend"));
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

const app = express();
app.disable("x-powered-by");

app.use(helmet({ crossOriginResourcePolicy: false }));
app.use(morgan("dev"));
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: "25mb" }));
app.use(express.urlencoded({ extended: true, limit: "25mb" }));

// Static media with Range support for voice/video notes
app.use("/uploads", (req, res, next) => {
  res.setHeader("Accept-Ranges", "bytes");
  next();
}, express.static(UPLOADS_DIR));

app.use(express.static(FRONTEND_DIR));

// Site Admin convenience login alias under /api/auth/admin-login as well as /api/admin/login
app.post("/api/auth/admin-login", (req, res) => {
  const email = String(req.body.email || "").trim();
  const password = String(req.body.password || "");
  if (email === "Admin" && password === "Admin") {
    const secret = process.env.JWT_SECRET || "twikky_dev_secret_change_me";
    const token = jwt.sign(
      { id: 0, sub: "site-admin", email: "Admin", role: "admin", firstName: "Site", lastName: "Admin" },
      secret,
      { expiresIn: "24h" }
    );
    return res.json({
      token,
      user: { id: 0, email: "Admin", first_name: "Site", last_name: "Admin", role: "admin", is_admin: true }
    });
  }
  return res.status(401).json({ error: "Invalid site admin credentials." });
});

app.use("/api/auth", require("./routes/auth"));
app.use("/api/users", require("./routes/users"));
app.use("/api/friends", require("./routes/friends"));
app.use("/api/follows", require("./routes/follows"));
app.use("/api/blocks", require("./routes/blocks"));
app.use("/api/posts", require("./routes/posts"));
app.use("/api/reactions", require("./routes/reactions"));
app.use("/api/stories", require("./routes/stories"));
app.use("/api/groups", require("./routes/groups"));
app.use("/api/group-chats", require("./routes/groupChats"));
app.use("/api/pages", require("./routes/pages"));
app.use("/api/reports", require("./routes/reports"));
app.use("/api/messages", require("./routes/messages"));
app.use("/api/presence", require("./routes/presence"));
app.use("/api/recommendations", require("./routes/recommendations"));
app.use("/api/search", require("./routes/search"));
app.use("/api/upload", require("./routes/upload"));
app.use("/api/admin", require("./routes/admin"));

app.get("/api/health", async (_req, res) => {
  try {
    await db.query("SELECT 1");
    res.json({ status: "ok", db: "connected" });
  } catch (err) {
    res.status(500).json({ status: "error", db: err.message });
  }
});

app.get("*", (_req, res) => {
  const indexPath = path.join(FRONTEND_DIR, "index.html");
  if (fs.existsSync(indexPath)) return res.sendFile(indexPath);
  res.status(404).json({ error: "Not found" });
});

const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/ws" });
const onlineSockets = new Map(); // userId -> Set<WebSocket>

wss.on("connection", (ws, req) => {
  try {
    const url = new URL(req.url, "http://localhost");
    const token = url.searchParams.get("token");
    const secret = process.env.JWT_SECRET || "twikky_dev_secret_change_me";
    const decoded = jwt.verify(token, secret);
    const userId = String(decoded.id ?? decoded.sub);
    ws.userId = userId;

    if (!onlineSockets.has(userId)) onlineSockets.set(userId, new Set());
    onlineSockets.get(userId).add(ws);

    ws.on("message", (raw) => {
      let msg;
      try { msg = JSON.parse(String(raw)); } catch { return; }
      if (!msg || !msg.type) return;

      // Typing indicator, WebRTC call signaling, group chat broadcasts
      if (msg.toUserId) {
        const targets = onlineSockets.get(String(msg.toUserId));
        if (targets) {
          const payload = JSON.stringify({ ...msg, fromUserId: userId });
          for (const client of targets) {
            if (client.readyState === 1) client.send(payload);
          }
        }
      } else if (msg.type === "group_chat_typing" || msg.type === "group_chat_msg") {
        const payload = JSON.stringify({ ...msg, fromUserId: userId });
        for (const [, set] of onlineSockets.entries()) {
          for (const client of set) {
            if (client.readyState === 1) client.send(payload);
          }
        }
      }
    });

    ws.on("close", () => {
      const set = onlineSockets.get(userId);
      if (set) {
        set.delete(ws);
        if (set.size === 0) onlineSockets.delete(userId);
      }
    });
  } catch {
    ws.close(4001, "Unauthorized");
  }
});

server.listen(PORT, () => {
  console.log(`Twikky full-stack server running on port ${PORT}`);
});
