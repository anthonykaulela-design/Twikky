require('dotenv').config();
const fs = require('fs');
const path = require('path');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const morgan = require('morgan');

const authRoutes = require('./routes/auth');
const postRoutes = require('./routes/posts');
const reactionRoutes = require('./routes/reactions');
const friendRoutes = require('./routes/friends');
const followRoutes = require('./routes/follows');
const userRoutes = require('./routes/users');
const blockRoutes = require('./routes/blocks');
const presenceRoutes = require('./routes/presence');
const recommendationRoutes = require('./routes/recommendations');
const messageRoutes = require('./routes/messages');
const uploadRoutes = require('./routes/upload');
const storyRoutes = require('./routes/stories');
const groupRoutes = require('./routes/groups');
const searchRoutes = require('./routes/search');

const app = express();

// Ensure uploads directory exists
const uploadsDir = path.join(__dirname, 'uploads');
fs.mkdirSync(uploadsDir, { recursive: true });

const allowedOrigins = (process.env.CLIENT_ORIGIN || '')
  .split(',')
  .map((origin) => origin.trim().replace(/\/+$/, ''))
  .filter(Boolean);

const corsOptions = {
  origin(origin, callback) {
    // Allow non-browser requests (health checks, curl, server-to-server)
    if (!origin) {
      return callback(null, true);
    }

    const normalizedOrigin = origin.replace(/\/+$/, '');
    if (allowedOrigins.length === 0 || allowedOrigins.includes(normalizedOrigin)) {
      return callback(null, true);
    }

    return callback(new Error(`Origin not allowed by CORS: ${origin}`));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
};

// Allow cross-origin loading of uploaded images/videos/voice/video notes from Cloudflare Workers frontend
app.use(
  helmet({
    crossOriginResourcePolicy: { policy: 'cross-origin' },
  })
);
app.use(cors(corsOptions));

app.use(express.json({ limit: '25mb' }));
app.use(morgan('combined'));

// Serve uploaded raw images, videos, voice notes & video notes
app.use('/uploads', express.static(uploadsDir));

// Health check for Render
app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'twikky-backend' });
});

// API routes
app.use('/api/auth', authRoutes);
app.use('/api/posts', postRoutes);
app.use('/api/reactions', reactionRoutes);
app.use('/api/friends', friendRoutes);
app.use('/api/follows', followRoutes);
app.use('/api/users', userRoutes);
app.use('/api/blocks', blockRoutes);
app.use('/api/presence', presenceRoutes);
app.use('/api/recommendations', recommendationRoutes);
app.use('/api/messages', messageRoutes);
app.use('/api/upload', uploadRoutes);
app.use('/api/stories', storyRoutes);
app.use('/api/groups', groupRoutes);
app.use('/api/search', searchRoutes);

// 404 handler
app.use((_req, res) => {
  res.status(404).json({ error: 'Route not found.' });
});

// Centralized error handler (including CORS & Multer errors)
app.use((err, _req, res, _next) => {
  if (err && err.message && err.message.startsWith('Origin not allowed by CORS')) {
    return res.status(403).json({ error: err.message });
  }
  if (err && err.name === 'MulterError') {
    return res.status(400).json({ error: err.message });
  }
  if (err && err.message === 'Only image and video files are allowed.') {
    return res.status(400).json({ error: err.message });
  }
  console.error('Unhandled server error:', err);
  return res.status(500).json({ error: 'Internal server error.' });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`Twikky backend running on port ${PORT}`);
});