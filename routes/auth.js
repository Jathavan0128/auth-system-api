
const express = require('express');
const bcrypt = require('bcrypt');
const { validationResult } = require('express-validator');
const sanitizeHtml = require('sanitize-html');
const asyncHandler = require('../middleware/asyncHandler');
const User = require('../models/User');
const RefreshToken = require('../models/RefreshToken');
const jwtUtil = require('../utils/jwt');
const ms = require('ms'); 

const {
  registerValidation,
  loginValidation,
  changePasswordValidation,
  forgotValidation,
  resetValidation,
  verifyEmailValidation,
} = require('../validation/authValidation');

const router = express.Router();
const BCRYPT_ROUNDS = 12;




function apiError(res, status, code, message, details) {
  return res.status(status).json({ error: { code, message, details } });
}


function msFromJwtExpire(expStr) {
  if (!expStr) return 7 * 24 * 60 * 60 * 1000;
  if (expStr.endsWith('d')) return parseInt(expStr) * 24 * 60 * 60 * 1000;
  if (expStr.endsWith('m')) return parseInt(expStr) * 60 * 1000;
  return 7 * 24 * 60 * 60 * 1000;
}


function setRefreshCookie(res, token) {
  const cookieOptions = {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.COOKIE_SECURE === 'true',
    maxAge: msFromJwtExpire(process.env.REFRESH_TOKEN_EXPIRES_IN || '7d'),
  };
  res.cookie('refreshToken', token, cookieOptions);
}


function clearRefreshCookie(res) {
  res.clearCookie('refreshToken', {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.COOKIE_SECURE === 'true',
  });
}


async function revokeAllRefreshTokensForUser(userId) {
  await RefreshToken.updateMany(
    { user: userId, revokedAt: { $exists: false } },
    { revokedAt: new Date() }
  );
}




router.post(
  '/register',
  registerValidation,
  asyncHandler(async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
      return apiError(res, 422, 'validation_error', 'Validation failed', errors.array());

    const name = sanitizeHtml(req.body.name || '');
    const email = req.body.email.toLowerCase();
    const password = req.body.password;

    const existing = await User.findOne({ email });
    if (existing) return apiError(res, 409, 'email_in_use', 'Email already registered');

    const hashed = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const user = await User.create({ name, email, password: hashed });

   
    const accessToken = jwtUtil.signAccessToken({ id: user._id, role: user.role });
    const { token: refreshJwt, jti } = jwtUtil.signRefreshToken({ id: user._id, role: user.role });

    const expiresAt = new Date(Date.now() + msFromJwtExpire(process.env.REFRESH_TOKEN_EXPIRES_IN));
    await RefreshToken.create({ jti, user: user._id, expiresAt });

    setRefreshCookie(res, refreshJwt);

    
    const verifyToken = jwtUtil.signEmailToken({ id: user._id });
    console.log(`[EMAIL STUB] Send verification token for ${user.email}: ${verifyToken}`);

    return res
      .status(201)
      .json({ message: 'Registered. Check email for verification token (stubbed).' });
  })
);


router.post(
  '/login',
  loginValidation,
  asyncHandler(async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
      return apiError(res, 422, 'validation_error', 'Validation failed', errors.array());

    const identifier = req.body.identifier.trim().toLowerCase();
    const password = req.body.password;

    const user = await User.findOne({ email: identifier }).select('+password');
    if (!user) return apiError(res, 401, 'invalid_credentials', 'Invalid credentials');

    const match = await bcrypt.compare(password, user.password);
    if (!match) return apiError(res, 401, 'invalid_credentials', 'Invalid credentials');

    const accessToken = jwtUtil.signAccessToken({ id: user._id, role: user.role });
    const { token: refreshJwt, jti } = jwtUtil.signRefreshToken({ id: user._id, role: user.role });

    const expiresAt = new Date(Date.now() + msFromJwtExpire(process.env.REFRESH_TOKEN_EXPIRES_IN));
    await RefreshToken.create({ jti, user: user._id, expiresAt });

    setRefreshCookie(res, refreshJwt);

    return res.json({ accessToken });
  })
);


router.post(
  '/refresh',
  asyncHandler(async (req, res) => {
    const token = req.cookies?.refreshToken;
    if (!token) return apiError(res, 401, 'missing_refresh', 'Refresh token missing');

    let payload;
    try {
      payload = jwtUtil.verifyRefreshToken(token);
    } catch (err) {
      return apiError(res, 401, 'invalid_refresh', 'Invalid refresh token');
    }

    const dbToken = await RefreshToken.findOne({ jti: payload.jti }).populate('user');
    if (!dbToken) return apiError(res, 401, 'invalid_refresh', 'Refresh token not found');
    if (dbToken.revokedAt) return apiError(res, 401, 'revoked_refresh', 'Refresh token revoked');
    if (dbToken.isExpired) return apiError(res, 401, 'expired_refresh', 'Refresh token expired');

    
    dbToken.revokedAt = new Date();

    const { token: newRefreshToken, jti: newJti } = jwtUtil.signRefreshToken({
      userId: dbToken.user._id,
    });

    const newDbToken = await RefreshToken.create({
      jti: newJti,
      user: dbToken.user._id,
      expiresAt: new Date(Date.now() + ms(jwtUtil.REFRESH_EXPIRES)), 
    });

    dbToken.replacedBy = newJti;
    await dbToken.save();

    
    const newAccessToken = jwtUtil.signAccessToken({
      userId: dbToken.user._id,
    });

    
    res.cookie('refreshToken', newRefreshToken, {
      httpOnly: true,
      secure: process.env.COOKIE_SECURE === 'true',
      sameSite: 'strict',
      maxAge: ms(jwtUtil.REFRESH_EXPIRES), 
    });

    return res.json({
      accessToken: newAccessToken,
    });
  })
);

router.post(
  '/logout',
  asyncHandler(async (req, res) => {
    const token = req.cookies?.refreshToken;
    if (token) {
      try {
        const payload = jwtUtil.verifyRefreshToken(token);
        await RefreshToken.findOneAndUpdate({ jti: payload.jti }, { revokedAt: new Date() });
      } catch (err) {
       
      }
    }
    clearRefreshCookie(res);
    return res.json({ message: 'Logged out' });
  })
);

router.post(
  '/forgot-password',
  forgotValidation,
  asyncHandler(async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
      return apiError(res, 422, 'validation_error', 'Validation failed', errors.array());

    const identifier = req.body.identifier.trim().toLowerCase();
    const user = await User.findOne({ email: identifier });

    if (!user) {
      console.log(
        `[PASSWORD RESET STUB] Forgot password requested for ${identifier} — user not found (noop)`
      );
      return res.json({ message: 'If the account exists, you will receive reset instructions.' });
    }

 
    const resetJwt = jwtUtil.signResetToken({ id: user._id });
    console.log(`[PASSWORD RESET STUB] Reset token for ${user.email}: ${resetJwt}`);

    return res.json({ message: 'If the account exists, you will receive reset instructions.' });
  })
);


router.post(
  '/reset-password',
  resetValidation,
  asyncHandler(async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
      return apiError(res, 422, 'validation_error', 'Validation failed', errors.array());

    const token = req.body.token;
    const newPassword = req.body.newPassword;

    let payload;
    try {
      payload = jwtUtil.verifyResetToken(token);
    } catch (err) {
      return apiError(res, 400, 'invalid_token', 'Invalid or expired reset token');
    }

    const user = await User.findById(payload.id).select('+password');
    if (!user) return apiError(res, 404, 'user_not_found', 'User not found');

    user.password = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
    await user.save();

   
    await revokeAllRefreshTokensForUser(user._id);

    return res.json({ message: 'Password has been reset' });
  })
);


router.post(
  '/verify-email',
  verifyEmailValidation,
  asyncHandler(async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
      return apiError(res, 422, 'validation_error', 'Validation failed', errors.array());

    const token = req.body.token;
    let payload;
    try {
      payload = jwtUtil.verifyEmailToken(token);
    } catch (err) {
      return apiError(res, 400, 'invalid_token', 'Invalid or expired verification token');
    }

    const user = await User.findById(payload.id);
    if (!user) return apiError(res, 404, 'user_not_found', 'User not found');

    user.isEmailVerified = true;
    await user.save();

    return res.json({ message: 'Email verified' });
  })
);

module.exports = router;
