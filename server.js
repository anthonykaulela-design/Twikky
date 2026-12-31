const express = require('express');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'twikky-dev-secret-change-in-prod';

const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const DB_FILE = path.join(DATA_DIR, 'db.json');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use(cors());
app.use(express.json({ limit: '20mb' }));
app.use('/uploads', express.static(UPLOAD_DIR));
app.use(express.static(__dirname));

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, UPLOAD_DIR),
  filename: (_, file, cb) => {
    const ext = path.extname(file.originalname || '').toLowerCase() || '.bin';
    cb(null, `${Date.now()}-${Math.random().toString(36).slice(2, 8)}${ext}`);
  },
});
const upload = multer({ storage, limits: { fileSize: 50 * 1024 * 1024 } });

function seedDb() {
  const hash = bcrypt.hashSync('Password123!', 10);
  return {
    seq: 1000,
    users: [
      {
        id: 1,
        first_name: 'Tebogo',
        last_name: 'Kaulela',
        email: 'tebogo@example.com',
        password_hash: hash,
        location: 'Kimberley',
        bio: 'L3 Technologies & L3 Markets · Sol Plaatje',
        verified: true,
        online: true,
      },
      {
        id: 2,
        first_name: 'Cashmere',
        last_name: 'Norvaland',
        email: 'cashmere@example.com',
        password_hash: hash,
        location: 'Kimberley',
        bio: 'Member',
        verified: false,
        online: true,
      },
      {
        id: 3,
        first_name: 'Meta',
        last_name: 'AI',
        email: 'metaai@twikky.local',
        password_hash: hash,
        location: 'Global',
        bio: 'AI Assistant',
        verified: true,
        online: true,
      },
    ],
    friendRequests: [
      { id: 1, name: 'Wjkdif Akhter', age_label: '1d', mutual: 0, status: 'pending' },
      { id: 2, name: 'Ali Boss', age_label: '25 w', mutual: 0, status: 'pending' },
      { id: 3, name: 'Kopano Magwaca', age_label: '18 w', mutual: 8, status: 'pending' },
      { id: 4, name: 'Desmond Qhumza', age_label: '25 w', mutual: 2, status: 'pending' },
      { id: 5, name: 'Sydney Seiphehlo', age_label: '1 y', mutual: 0, status: 'pending' },
    ],
    friends: [
      { id: 2, name: 'Cashmere Norvaland', online: true },
      { id: 10, name: 'Tshepo', online: true },
      { id: 11, name: 'Thabang', online: true },
      { id: 12, name: 'Mxolisi', online: true },
      { id: 13, name: 'Cedric', online: false },
    ],
    suggestions: ['Kgomotso Molefe', 'Lerato Dlamini', 'Thabo Mokoena', 'Naledi Chirwa'],
    invites: [],
    birthdays: {
      today: [
        { id: 1, name: 'Lovemore Leeuw', age: 33 },
        { id: 2, name: 'Karabo Kiarah Ruiters', age: 26 },
      ],
      upcoming: [
        { id: 3, name: 'Leigh Kia Taote', date: '32 years old · Soon' },
        { id: 4, name: 'Azania Wa Mokgatlho', date: '3 January' },
        { id: 5, name: 'Tiffany Grace', date: '4 January' },
      ],
    },
    groups: [
      {
        id: 1,
        name: 'YOU Forex traders.',
        privacy: 'Public group',
        members: '594K members',
        new_posts: '25+ new posts',
        joined: true,
        cover_text: 'GLOBAL FOREX COMMUNITY · Zhigolds.com · exness IB',
        posts: [
          { id: 901, author: 'Mohammad Ali', feeling: 'sad', time: '10h', content: 'Market check-in for today.', reactions: 14, comments: [] },
        ],
      },
      { id: 2, name: '.Net Core Developer | ASP.NET MVC...', privacy: 'Public group', members: '82K members', new_posts: '25+ new posts', joined: true, cover_text: 'ASP.NET Community', posts: [] },
      { id: 3, name: 'Forex Trading For Beginners Traders', privacy: 'Public group', members: '110K members', new_posts: '25+ new posts', joined: true, cover_text: 'Beginners Desk', posts: [] },
      { id: 4, name: 'Forex trader for beginners', privacy: 'Public group', members: '45K members', new_posts: '6 new posts', joined: true, cover_text: 'Starter Notes', posts: [] },
      { id: 5, name: 'Forex Trading Guru', privacy: 'Public group', members: '67K members', new_posts: '7 new posts', joined: true, cover_text: 'Price Action', posts: [] },
      { id: 6, name: 'FOREX TRADING FOR BEGINNERS', privacy: 'Public group', members: '130K members', new_posts: '25+ new posts', joined: true, cover_text: 'Community Signals', posts: [] },
      { id: 7, name: 'Forex & Binary Traders Community', privacy: 'Public group', members: '58K members', new_posts: '12 new posts', joined: true, cover_text: 'Traders Room', posts: [] },
      { id: 8, name: 'Kasi Small Business Ideas', privacy: 'Public group', members: '190K members', new_posts: '25+ new posts', joined: true, cover_text: 'Local Enterprise', posts: [] },
      {
        id: 9,
        name: 'Candidate Attorneys',
        privacy: 'Public group',
        members: '54K members',
        new_posts: '25+ new posts',
        joined: true,
        cover_text: 'LLB & Articles',
        posts: [
          {
            id: 902,
            author: 'Malai Angelina',
            feeling: '',
            time: '26m',
            content: 'My name is Malai Angelina Malema, 28 years old based in polokwane. I hold higher certification in law and I am currently busy with my LLB.',
            reactions: 90,
            comments: [],
          },
        ],
      },
    ],
    stories: [
      { id: 1, author: 'Siyamkele Kaulela', badge: 1, caption: 'Story' },
      { id: 2, author: 'Brenda Mthethwa', badge: 1, caption: 'LA KA DLA NEWS' },
      { id: 3, author: 'Dera Space', badge: 6, caption: 'Feature' },
    ],
    posts: [
      {
        id: 1,
        author: 'Tebogo Kaulela',
        source: 'friends',
        verified: false,
        pinned: true,
        time: '3d',
        content: 'Pinned post — L3 Markets: We hereby invite traders to trade with us through a Deriv-powered trading platform. Follow the link below if you are interested.',
        feeling: '',
        media_url: '',
        media_type: '',
        reactions: 97,
        comments: [],
        shares: 8,
        favourite: true,
        saved: false,
      },
      {
        id: 2,
        author: 'SABC News',
        source: 'pages',
        verified: true,
        pinned: false,
        time: '18h',
        content: 'WORLD — Trump saw Israeli intelligence suggesting Cuba threat.',
        feeling: '',
        media_url: '',
        media_type: '',
        reactions: 412,
        comments: [],
        shares: 55,
        favourite: false,
        saved: false,
      },
      {
        id: 3,
        author: 'Tsence',
        source: 'groups',
        verified: false,
        pinned: false,
        time: '10m',
        content: 'HAPPY NEW YEAR 2027 FROM TSENCE! A new year brings new hopes, fresh opportunities, and endless possibilities.',
        feeling: '',
        media_url: '',
        media_type: '',
        reactions: 29,
        comments: [],
        shares: 3,
        favourite: true,
        saved: false,
      },
    ],
    reels: [
      { id: 1, creator: 'The Path to Awakening', caption: 'And what they say stays inside', likes: 53920, comments: 675, shares: 5300, liked: false, following: false },
    ],
    notes: [
      { id: 1, name: 'Your note', text: 'Share a note...' },
      { id: 2, name: 'Tshepo', text: 'Active' },
      { id: 3, name: 'Thabang', text: 'On the road' },
      { id: 4, name: 'Mxolisi', text: 'Kimberley' },
      { id: 5, name: 'Cedric', text: 'Busy' },
    ],
    inbox: [
      { peer_id: 2, name: 'Cashmere Norvaland', online: true, unread: 0, preview: '👍', attachment: false },
      { peer_id: 21, name: 'Mendi Cycles', online: false, unread: 0, preview: 'You sent an attachment.', attachment: true },
      { peer_id: 22, name: 'Absa South Africa', online: false, unread: 0, preview: '🙏', attachment: false },
      { peer_id: 3, name: 'Meta AI', online: true, unread: 0, preview: "That's a grown man decision, my guy. And I resp...", attachment: false },
      { peer_id: 23, name: 'Telkom', online: false, unread: 0, preview: 'Telkom sent an attachment.', attachment: true },
      { peer_id: 24, name: 'Eskom Hld SOC Ltd', online: false, unread: 0, preview: 'You: Hi id like to sell your entire products su...', attachment: false },
      { peer_id: 25, name: 'Cell C', online: false, unread: 0, preview: "You're most welcom...", attachment: false },
      { peer_id: 26, name: 'Smartcall', online: false, unread: 0, preview: 'You: Good da...', attachment: false },
      { peer_id: 27, name: 'Vodacom', online: false, unread: 0, preview: 'Dear Tebogo Kaulela,...', attachment: false },
    ],
    messages: {
      2: [
        { id: 1, fromMe: true, body: "It means I'm done just adding the other js files and will request that you make a 15% payment before I send the full work with its source code", time: 'Mon', replyTo: null, reaction: '' },
        { id: 2, fromMe: false, body: 'Message me whatsapp', time: 'Mon', replyTo: null, reaction: '👍' },
        { id: 3, fromMe: true, body: "I've been trying to send you messages but you haven't opened them", time: 'Tue 00:53', replyTo: null, reaction: '' },
        { id: 4, fromMe: false, body: 'Wait lemme answer', time: 'Tue 00:54', replyTo: "I've been trying to send you messages but you haven't opened them", reaction: '' },
        { id: 5, fromMe: true, body: 'Sure', time: 'Tue 00:55', replyTo: null, reaction: '' },
        { id: 6, fromMe: true, body: 'Ola, when are you making the payment?', time: 'Tue 18:47', replyTo: null, reaction: '' },
        { id: 7, fromMe: false, body: '👍', time: 'Tue 21:35', replyTo: null, reaction: '' },
      ],
    },
    notifications: [
      { id: 1, section: 'Today', text: 'You followed Telkom RICA Agents. See what fans are sharing in their community space.', time: '13h', read: false, requestId: null },
      { id: 2, section: 'Today', text: 'You followed Vuyo Vincent Dlamini. See what fans are sharing in their community space.', time: '13h', read: false, requestId: null },
      { id: 3, section: 'Earlier', text: 'Wjkdif Akhter sent you a friend request.', time: 'Yesterday at 03:52', read: false, requestId: 1 },
      { id: 4, section: 'Earlier', text: 'You followed Modern Home... See what fans are sharing in their community space.', time: '1d', read: false, requestId: null },
      { id: 5, section: 'Earlier', text: 'You followed Lulengt One-Stop... See what fans are sharing in their community space.', time: '1d', read: false, requestId: null },
    ],
    listings: [
      { id: 1, title: 'Shanty', category: 'Home', price_zar: 1200, old_price_zar: null, location: 'Kimberley', radius_km: 65, availability: 'single', delivery: false, ai_label: false, media_url: '' },
      { id: 2, title: 'VW Citi Golf', category: 'Vehicles', price_zar: 6500, old_price_zar: 7500, location: 'Kimberley', radius_km: 65, availability: 'single', delivery: true, ai_label: false, media_url: '' },
      { id: 3, title: 'Orthopaedic Mattress', category: 'Home', price_zar: 2400, old_price_zar: null, location: 'Kimberley', radius_km: 65, availability: 'single', delivery: false, ai_label: false, media_url: '' },
      { id: 4, title: 'Zinc Room Structure', category: 'Home', price_zar: 3800, old_price_zar: null, location: 'Kimberley', radius_km: 65, availability: 'single', delivery: true, ai_label: false, media_url: '' },
    ],
    savedItems: [
      { id: 1, kind: 'Post', collection: 'Civic', title: 'Dikgatlong Local Municipality...', meta: 'Post · Lefa Leeuw' },
      { id: 2, kind: 'Post', collection: 'General', title: 'Grab them in the comment s...', meta: 'Post · 1 photo · Esther Chukwu' },
      { id: 3, kind: 'Post', collection: 'General', title: 'Hello everyone. Took a mom...', meta: 'Post · Naledi Chirwa' },
      { id: 4, kind: 'Post', collection: 'Logistics', title: '34 tons Sidetippers needed...', meta: 'Post · Williams Johnson' },
      { id: 5, kind: 'Reels', collection: 'General', title: 'This woman packed four yea...', meta: 'Reels · Ebenezer Agbey Quist' },
      { id: 6, kind: 'Post', collection: 'Opportunities', title: 'NC Compliance Solutions...', meta: 'Post · 1 photo · NC Compliance Solutions' },
    ],
    events: [
      { id: 1, title: 'BOONTJIESKRAAL FARM', date: 'Friday, 01 January 2027 · Gates open: 08:00 - 22:00', location: 'Boontjieskraal Farm', interested: 42, going: false },
      { id: 2, title: 'Family Picnic Day', date: 'Tomorrow at 08:00 · Shared to WARD 30', location: 'Boontjieskraal Incubation', interested: 93, going: false },
    ],
    ads: [],
    orders: [],
    reports: [],
    supportInbox: [
      { id: 1, title: 'Account & Community Check', status: 'Resolved', note: 'No active restrictions on Twikky.' },
    ],
    settings: {
      theme: 'light', // 'light' (Facebook blue/white) | 'dark' (Black & Yellow)
      language: 'English',
      dataSaver: false,
      earlyAccess: false,
    },
    calls: [],
  };
}

let db = fs.existsSync(DB_FILE) ? JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) : seedDb();
function saveDb() { fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2)); }
function nextId() { db.seq += 1; return db.seq; }

function auth(req, res, next) {
  const hdr = req.headers.authorization || '';
  const token = hdr.startsWith('Bearer ') ? hdr.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function getCurrentUser(req) {
  return db.users.find((u) => u.id === req.user.id) || db.users[0];
}

function signUpHandler(req, res) {
  const firstName = String(req.body.firstName || req.body.first_name || '').trim();
  const lastName = String(req.body.lastName || req.body.last_name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const location = String(req.body.location || 'Kimberley').trim();

  if (!email || !password || password.length < 6) {
    return res.status(400).json({ error: 'Email and password (at least 6 characters) are required.' });
  }
  if (db.users.some((u) => u.email.toLowerCase() === email)) {
    return res.status(409).json({ error: 'An account with this email already exists.' });
  }

  const user = {
    id: nextId(),
    first_name: firstName || 'Twikky',
    last_name: lastName || 'User',
    email,
    password_hash: bcrypt.hashSync(password, 10),
    location: location || 'Kimberley',
    bio: 'Twikky Member',
    verified: false,
    online: true,
  };
  db.users.push(user);
  saveDb();

  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '7d' });
  res.status(201).json({
    token,
    user: { id: user.id, first_name: user.first_name, last_name: user.last_name, email: user.email, location: user.location, bio: user.bio },
  });
}

function signInHandler(req, res) {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const user = db.users.find((u) => u.email.toLowerCase() === email);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    return res.status(401).json({ error: 'Invalid email or password.' });
  }
  user.online = true;
  saveDb();
  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '7d' });
  res.json({
    token,
    user: { id: user.id, first_name: user.first_name, last_name: user.last_name, email: user.email, location: user.location, bio: user.bio },
  });
}

// Auth routes
app.post('/api/auth/signup', signUpHandler);
app.post('/api/auth/register', signUpHandler);
app.post('/api/auth/signin', signInHandler);
app.post('/api/auth/login', signInHandler);
app.get('/api/auth/me', auth, (req, res) => {
  const u = getCurrentUser(req);
  res.json({ id: u.id, first_name: u.first_name, last_name: u.last_name, email: u.email, location: u.location, bio: u.bio });
});
app.post('/api/auth/switch', auth, (req, res) => {
  const target = db.users.find((u) => u.id === Number(req.body.userId)) || db.users[0];
  const token = jwt.sign({ id: target.id }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: target.id, first_name: target.first_name, last_name: target.last_name, email: target.email, location: target.location, bio: target.bio } });
});
app.post('/api/auth/logout', auth, (req, res) => {
  const u = getCurrentUser(req);
  if (u) { u.online = false; saveDb(); }
  res.json({ ok: true });
});

// Upload & Bootstrap
app.post('/api/upload', auth, upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Missing file' });
  const mime = req.file.mimetype || '';
  res.json({ url: `/uploads/${req.file.filename}`, mediaType: mime.startsWith('video/') ? 'video' : mime.startsWith('audio/') ? 'audio' : 'image' });
});

app.get('/api/bootstrap', auth, (req, res) => {
  const me = getCurrentUser(req);
  res.json({
    brand: 'Twikky',
    me: { id: me.id, first_name: me.first_name, last_name: me.last_name, email: me.email, location: me.location, bio: me.bio },
    accounts: db.users.map((u) => ({ id: u.id, name: `${u.first_name} ${u.last_name}`, email: u.email })),
    stories: db.stories,
    posts: db.posts,
    reels: db.reels,
    friendRequests: db.friendRequests.filter((r) => r.status === 'pending'),
    friends: db.friends,
    suggestions: db.suggestions,
    invites: db.invites,
    birthdays: db.birthdays,
    groups: db.groups,
    notes: db.notes,
    inbox: db.inbox,
    notifications: db.notifications,
    listings: db.listings,
    savedItems: db.savedItems,
    events: db.events,
    ads: db.ads,
    orders: db.orders,
    reports: db.reports,
    supportInbox: db.supportInbox,
    settings: db.settings,
    calls: db.calls,
  });
});

// Search
app.get('/api/search', auth, (req, res) => {
  const q = String(req.query.q || '').toLowerCase();
  res.json({
    posts: db.posts.filter((p) => p.content.toLowerCase().includes(q) || p.author.toLowerCase().includes(q)),
    groups: db.groups.filter((g) => g.name.toLowerCase().includes(q)),
    listings: db.listings.filter((m) => m.title.toLowerCase().includes(q) || m.location.toLowerCase().includes(q)),
    friends: db.friends.filter((f) => f.name.toLowerCase().includes(q)),
  });
});

// Feed & Posts
app.get('/api/feed', auth, (req, res) => {
  const filter = req.query.filter || 'all';
  if (filter === 'favourites') return res.json(db.posts.filter((p) => p.favourite));
  if (filter === 'all') return res.json(db.posts);
  res.json(db.posts.filter((p) => p.source === filter));
});
app.post('/api/posts', auth, (req, res) => {
  const me = getCurrentUser(req);
  const p = {
    id: nextId(),
    author: `${me.first_name} ${me.last_name}`,
    source: req.body.source || 'friends',
    verified: Boolean(me.verified),
    pinned: false,
    time: 'Just now',
    content: req.body.content || '',
    feeling: req.body.feeling || '',
    media_url: req.body.mediaUrl || '',
    media_type: req.body.mediaType || '',
    reactions: 0,
    comments: [],
    shares: 0,
    favourite: Boolean(req.body.favourite),
    saved: false,
  };
  db.posts.unshift(p);
  saveDb();
  res.status(201).json(p);
});
app.post('/api/posts/:id/react', auth, (req, res) => {
  const p = db.posts.find((x) => x.id === Number(req.params.id));
  if (!p) return res.status(404).json({ error: 'Post not found' });
  p.reactions += 1;
  saveDb();
  res.json(p);
});
app.post('/api/posts/:id/comment', auth, (req, res) => {
  const me = getCurrentUser(req);
  const p = db.posts.find((x) => x.id === Number(req.params.id));
  if (!p) return res.status(404).json({ error: 'Post not found' });
  p.comments.push({ id: nextId(), author: `${me.first_name} ${me.last_name}`, text: req.body.text || '' });
  saveDb();
  res.json(p);
});
app.post('/api/posts/:id/share', auth, (req, res) => {
  const p = db.posts.find((x) => x.id === Number(req.params.id));
  if (!p) return res.status(404).json({ error: 'Post not found' });
  p.shares += 1;
  saveDb();
  res.json(p);
});
app.patch('/api/posts/:id/pin', auth, (req, res) => {
  const p = db.posts.find((x) => x.id === Number(req.params.id));
  if (!p) return res.status(404).json({ error: 'Post not found' });
  p.pinned = Boolean(req.body.pinned);
  saveDb();
  res.json(p);
});
app.post('/api/posts/:id/save', auth, (req, res) => {
  const p = db.posts.find((x) => x.id === Number(req.params.id));
  if (!p) return res.status(404).json({ error: 'Post not found' });
  p.saved = true;
  db.savedItems.unshift({ id: nextId(), kind: 'Post', collection: req.body.collection || 'General', title: (p.content || 'Saved post').slice(0, 44), meta: `Post · ${p.author}` });
  saveDb();
  res.json({ ok: true, savedItems: db.savedItems });
});

// Stories
app.get('/api/stories', auth, (_, res) => res.json(db.stories));
app.post('/api/stories', auth, (req, res) => {
  const me = getCurrentUser(req);
  const s = { id: nextId(), author: `${me.first_name} ${me.last_name}`, badge: 1, caption: req.body.caption || 'Story' };
  db.stories.unshift(s);
  saveDb();
  res.status(201).json(s);
});

// Friends & Birthdays
app.get('/api/friends', auth, (_, res) => res.json({ requests: db.friendRequests.filter((r) => r.status === 'pending'), friends: db.friends }));
app.get('/api/friends/suggestions', auth, (_, res) => res.json(db.suggestions));
app.patch('/api/friends/requests/:id', auth, (req, res) => {
  const r = db.friendRequests.find((x) => x.id === Number(req.params.id));
  if (!r) return res.status(404).json({ error: 'Request not found' });
  r.status = req.body.action === 'confirm' ? 'accepted' : 'deleted';
  if (r.status === 'accepted') db.friends.unshift({ id: nextId(), name: r.name, online: true });
  saveDb();
  res.json(r);
});
app.post('/api/friends/invite', auth, (req, res) => {
  const inv = { id: nextId(), target: req.body.target || 'Friend', time: 'Just now' };
  db.invites.unshift(inv);
  saveDb();
  res.status(201).json(inv);
});
app.get('/api/birthdays', auth, (_, res) => res.json(db.birthdays));
app.post('/api/birthdays/wish', auth, (req, res) => {
  const peerId = 2;
  db.messages[peerId] = db.messages[peerId] || [];
  db.messages[peerId].push({ id: nextId(), fromMe: true, body: `Happy birthday, ${req.body.name}!`, time: 'Now', replyTo: null, reaction: '' });
  saveDb();
  res.json({ ok: true });
});

// Groups
app.get('/api/groups', auth, (_, res) => res.json(db.groups));
app.get('/api/groups/:id', auth, (req, res) => {
  const g = db.groups.find((x) => x.id === Number(req.params.id));
  if (!g) return res.status(404).json({ error: 'Group not found' });
  res.json(g);
});
app.post('/api/groups', auth, (req, res) => {
  const g = {
    id: nextId(),
    name: req.body.name || 'New Group',
    privacy: req.body.privacy || 'Public group',
    members: '1 member',
    new_posts: '0 new posts',
    joined: true,
    cover_text: req.body.description || 'Twikky Community',
    posts: [],
  };
  db.groups.unshift(g);
  saveDb();
  res.status(201).json(g);
});
app.post('/api/groups/:id/invite', auth, (req, res) => {
  const g = db.groups.find((x) => x.id === Number(req.params.id));
  if (!g) return res.status(404).json({ error: 'Group not found' });
  db.invites.unshift({ id: nextId(), groupId: g.id, target: req.body.target || 'Member', time: 'Just now' });
  saveDb();
  res.json({ ok: true });
});
app.post('/api/groups/:id/posts', auth, (req, res) => {
  const me = getCurrentUser(req);
  const g = db.groups.find((x) => x.id === Number(req.params.id));
  if (!g) return res.status(404).json({ error: 'Group not found' });
  g.posts.unshift({ id: nextId(), author: `${me.first_name} ${me.last_name}`, feeling: req.body.feeling || '', time: 'Just now', content: req.body.content || '', reactions: 0, comments: [] });
  saveDb();
  res.status(201).json(g);
});

// Messages, Notes & Calls
app.get('/api/messages/inbox', auth, (_, res) => res.json(db.inbox));
app.get('/api/notes', auth, (_, res) => res.json(db.notes));
app.post('/api/notes', auth, (req, res) => {
  db.notes[0].text = req.body.text || 'Share a note...';
  saveDb();
  res.json(db.notes[0]);
});
app.get('/api/messages/:peerId', auth, (req, res) => {
  const pid = Number(req.params.peerId);
  const t = db.inbox.find((x) => x.peer_id === pid);
  if (t) t.unread = 0;
  saveDb();
  res.json(db.messages[pid] || []);
});
app.patch('/api/messages/:peerId/read', auth, (req, res) => {
  const pid = Number(req.params.peerId);
  const t = db.inbox.find((x) => x.peer_id === pid);
  if (t) t.unread = 0;
  saveDb();
  res.json({ ok: true });
});
app.post('/api/messages/:peerId', auth, (req, res) => {
  const pid = Number(req.params.peerId);
  db.messages[pid] = db.messages[pid] || [];
  const msg = { id: nextId(), fromMe: true, body: req.body.body || '', time: 'Now', replyTo: req.body.replyTo || null, reaction: '' };
  db.messages[pid].push(msg);
  const t = db.inbox.find((x) => x.peer_id === pid);
  if (t) t.preview = `You: ${msg.body}`;
  if (pid === 3) {
    const aiReply = { id: nextId(), fromMe: false, body: `Meta AI: ${msg.body || 'How can I help?'}`, time: 'Now', replyTo: msg.body, reaction: '' };
    db.messages[pid].push(aiReply);
    if (t) t.preview = aiReply.body;
  }
  saveDb();
  res.status(201).json(msg);
});
app.post('/api/calls', auth, (req, res) => {
  const c = { id: nextId(), peer: req.body.peer, type: req.body.type, time: new Date().toLocaleTimeString() };
  db.calls.unshift(c);
  saveDb();
  res.status(201).json(c);
});

// Reels
app.get('/api/reels', auth, (_, res) => res.json(db.reels));
app.post('/api/reels/:id/like', auth, (req, res) => {
  const r = db.reels.find((x) => x.id === Number(req.params.id));
  if (!r) return res.status(404).json({ error: 'Reel not found' });
  r.liked = !r.liked;
  r.likes += r.liked ? 1 : -1;
  saveDb();
  res.json(r);
});
app.post('/api/reels/:id/follow', auth, (req, res) => {
  const r = db.reels.find((x) => x.id === Number(req.params.id));
  if (!r) return res.status(404).json({ error: 'Reel not found' });
  r.following = !r.following;
  saveDb();
  res.json(r);
});
app.post('/api/reels/:id/comment', auth, (req, res) => {
  const r = db.reels.find((x) => x.id === Number(req.params.id));
  if (!r) return res.status(404).json({ error: 'Reel not found' });
  r.comments += 1;
  saveDb();
  res.json(r);
});
app.post('/api/reels/:id/share', auth, (req, res) => {
  const r = db.reels.find((x) => x.id === Number(req.params.id));
  if (!r) return res.status(404).json({ error: 'Reel not found' });
  r.shares += 1;
  saveDb();
  res.json(r);
});

// Notifications
app.get('/api/notifications', auth, (_, res) => res.json(db.notifications));
app.post('/api/notifications/read-all', auth, (_, res) => {
  db.notifications.forEach((n) => (n.read = true));
  saveDb();
  res.json({ ok: true });
});
app.post('/api/notifications/:id/read', auth, (req, res) => {
  const n = db.notifications.find((x) => x.id === Number(req.params.id));
  if (n) n.read = true;
  saveDb();
  res.json({ ok: true });
});

// Marketplace
app.get('/api/marketplace/categories', auth, (_, res) => res.json(['Home', 'Vehicles', 'Electronics', 'Property', 'Services']));
app.get('/api/marketplace', auth, (req, res) => {
  const cat = req.query.category;
  if (!cat || cat === 'all') return res.json(db.listings);
  res.json(db.listings.filter((m) => m.category === cat));
});
app.post('/api/marketplace', auth, (req, res) => {
  const item = {
    id: nextId(),
    title: req.body.title || 'Listing',
    category: req.body.category || 'General',
    price_zar: Number(req.body.price_zar || 0),
    old_price_zar: req.body.old_price_zar ? Number(req.body.old_price_zar) : null,
    location: req.body.location || 'Kimberley',
    radius_km: 65,
    availability: req.body.availability || 'single',
    delivery: Boolean(req.body.delivery),
    ai_label: Boolean(req.body.ai_label),
    media_url: req.body.media_url || '',
  };
  db.listings.unshift(item);
  saveDb();
  res.status(201).json(item);
});

// Saved, Events, Ads, Orders, Help & Settings
app.get('/api/saved', auth, (_, res) => res.json(db.savedItems));
app.get('/api/events', auth, (_, res) => res.json(db.events));
app.post('/api/events', auth, (req, res) => {
  const ev = { id: nextId(), title: req.body.title || 'Event', date: req.body.date || 'Upcoming', location: req.body.location || 'Kimberley', interested: 1, going: true };
  db.events.unshift(ev);
  saveDb();
  res.status(201).json(ev);
});
app.post('/api/events/:id/interested', auth, (req, res) => {
  const ev = db.events.find((x) => x.id === Number(req.params.id));
  if (!ev) return res.status(404).json({ error: 'Event not found' });
  ev.interested += 1;
  saveDb();
  res.json(ev);
});

app.get('/api/ads', auth, (_, res) => res.json(db.ads));
app.get('/api/ads/summary', auth, (_, res) => {
  res.json({
    range: 'Last 60 days',
    reach: db.ads.reduce((a, b) => a + b.reach, 0),
    engagement: db.ads.reduce((a, b) => a + b.engagement, 0),
    clicks: db.ads.reduce((a, b) => a + b.clicks, 0),
  });
});
app.post('/api/ads', auth, (req, res) => {
  const ad = { id: nextId(), objective: req.body.objective, title: req.body.title, status: 'active', reach: 0, engagement: 0, clicks: 0 };
  db.ads.unshift(ad);
  saveDb();
  res.status(201).json(ad);
});

app.get('/api/orders', auth, (_, res) => res.json(db.orders));
app.post('/api/storage/clear', auth, (_, res) => res.json({ ok: true, clearedAt: new Date().toISOString() }));
app.get('/api/help', auth, (_, res) => res.json({ help: 'Twikky Help Centre', creatorSupport: 'Creator Studio Support', about: 'Twikky Social Platform · Kimberley, South Africa' }));
app.get('/api/account-status', auth, (_, res) => res.json({ status: 'Good standing', restrictions: [] }));
app.get('/api/support-inbox', auth, (_, res) => res.json(db.supportInbox));
app.post('/api/reports', auth, (req, res) => {
  const rep = { id: nextId(), reason: req.body.reason || 'General issue', status: 'Received', time: new Date().toISOString() };
  db.reports.unshift(rep);
  saveDb();
  res.status(201).json(rep);
});

app.get('/api/settings', auth, (_, res) => res.json(db.settings));
app.patch('/api/settings', auth, (req, res) => {
  if (typeof req.body.darkMode === 'boolean') {
    req.body.theme = req.body.darkMode ? 'dark' : 'light';
  }
  Object.assign(db.settings, req.body);
  saveDb();
  res.json(db.settings);
});

// Always return JSON on unmatched API routes
app.use('/api', (req, res) => {
  res.status(404).json({ error: `API route not found: ${req.method} ${req.originalUrl}` });
});

app.listen(PORT, () => console.log(`Twikky server running at http://localhost:${PORT}`));