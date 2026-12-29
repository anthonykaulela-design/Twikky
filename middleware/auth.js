const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET || 'twikky_dev_secret_change_me';

function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Unauthorized' });

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
}

// Works whether a route uses `require('../middleware/auth')` OR `const { auth, JWT_SECRET } = require('../middleware/auth')`
auth.auth = auth;
auth.JWT_SECRET = JWT_SECRET;
module.exports = auth;

module.exports = { pool, initDB };