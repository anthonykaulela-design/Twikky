const jwt = require('jsonwebtoken');

const ADMIN_TOKEN_SUB = 'site-admin';

module.exports = function requireAuth(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required. Please log in to Twikky.' });
  }
  const token = header.split(' ')[1];
  try {
    const secret = process.env.JWT_SECRET || 'twikky_dev_secret_change_me';
    const decoded = jwt.verify(token, secret);
    req.user = decoded;
    req.isSiteAdmin = decoded.role === 'admin' || decoded.sub === ADMIN_TOKEN_SUB;
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired session token.' });
  }
};
