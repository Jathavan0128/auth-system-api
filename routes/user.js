
const express = require('express');
const asyncHandler = require('../middleware/asyncHandler');
const authenticate = require('../middleware/authenticate');
const { validationResult } = require('express-validator');
const sanitizeHtml = require('sanitize-html');
const bcrypt = require('bcrypt');
const User = require('../models/User');
const RefreshToken = require('../models/RefreshToken');
const { changePasswordValidation } = require('../validation/authValidation');

const router = express.Router();
const BCRYPT_ROUNDS = 12;

function apiError(res, status, code, message, details) {
  return res.status(status).json({ error: { code, message, details } });
}


router.get('/me', authenticate, asyncHandler(async (req, res) => {
  const user = await User.findById(req.user.id).select('-password');
  if (!user) return apiError(res, 404, 'not_found', 'User not found');
  res.json({ user });
}));


router.patch('/me', authenticate, asyncHandler(async (req, res) => {
  const allowed = {};
  if (req.body.name) allowed.name = sanitizeHtml(req.body.name);


  const user = await User.findByIdAndUpdate(req.user.id, allowed, { new: true }).select('-password');
  if (!user) return apiError(res, 404, 'not_found', 'User not found');
  res.json({ user });
}));


router.patch('/password', authenticate, changePasswordValidation, asyncHandler(async (req, res) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) return apiError(res, 422, 'validation_error', 'Validation failed', errors.array());

  const { oldPassword, newPassword } = req.body;
  const user = await User.findById(req.user.id).select('+password');
  if (!user) return apiError(res, 404, 'not_found', 'User not found');

  const match = await bcrypt.compare(oldPassword, user.password);
  if (!match) return apiError(res, 401, 'invalid_credentials', 'Old password is incorrect');

  user.password = await bcrypt.hash(newPassword, BCRYPT_ROUNDS);
  await user.save();

 
  await RefreshToken.updateMany({ user: user._id, revokedAt: { $exists: false } }, { revokedAt: new Date() });

  res.json({ message: 'Password changed; other sessions invalidated' });
}));

module.exports = router;
