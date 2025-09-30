
const jwtUtil = require('../utils/jwt');

module.exports = (req, res, next) => {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: { code: 'auth_required', message: 'Authorization header missing' } });
  }
  const token = header.split(' ')[1];
  try {
    const payload = jwtUtil.verifyAccessToken(token);
    req.user = { id: payload.id, role: payload.role };
    return next();
  } catch (err) {
    return res.status(401).json({ error: { code: 'invalid_token', message: 'Invalid or expired access token' } });
  }
};
