
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');


const ACCESS_EXPIRES = process.env.ACCESS_TOKEN_EXPIRES_IN || '15m';
const REFRESH_EXPIRES = process.env.REFRESH_TOKEN_EXPIRES_IN || '7d';
const RESET_EXPIRES = process.env.RESET_TOKEN_EXPIRES_IN || '15m';      
const EMAIL_EXPIRES = process.env.EMAIL_TOKEN_EXPIRES_IN || '1h';      


function signAccessToken(payload) {
  return jwt.sign(payload, process.env.ACCESS_TOKEN_SECRET, { expiresIn: ACCESS_EXPIRES });
}

function verifyAccessToken(token) {
  return jwt.verify(token, process.env.ACCESS_TOKEN_SECRET);
}


function signRefreshToken(payload) {
  const jti = uuidv4();
  const token = jwt.sign(
    { ...payload, jti },
    process.env.REFRESH_TOKEN_SECRET,
    { expiresIn: REFRESH_EXPIRES }
  );
  return { token, jti };
}

function verifyRefreshToken(token) {
  return jwt.verify(token, process.env.REFRESH_TOKEN_SECRET);
}

function signResetToken(payload) {
  return jwt.sign(payload, process.env.RESET_TOKEN_SECRET, { expiresIn: RESET_EXPIRES });
}

function verifyResetToken(token) {
  return jwt.verify(token, process.env.RESET_TOKEN_SECRET);
}


function signEmailToken(payload) {
  return jwt.sign(payload, process.env.EMAIL_TOKEN_SECRET, { expiresIn: EMAIL_EXPIRES });
}

function verifyEmailToken(token) {
  return jwt.verify(token, process.env.EMAIL_TOKEN_SECRET);
}

module.exports = {
 
  signAccessToken,
  verifyAccessToken,

  signRefreshToken,
  verifyRefreshToken,

  signResetToken,
  verifyResetToken,

  signEmailToken,
  verifyEmailToken,

  ACCESS_EXPIRES,
  REFRESH_EXPIRES,
  RESET_EXPIRES,
  EMAIL_EXPIRES
};
