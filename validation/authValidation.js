
const { body } = require('express-validator');

const passwordRules = body('password')
    .isLength({ min: 10 }).withMessage('Password must be at least 10 characters')
    .matches(/[A-Z]/).withMessage('Password must include at least one uppercase letter')
    .matches(/[a-z]/).withMessage('Password must include at least one lowercase letter')
    .matches(/\d/).withMessage('Password must include at least one number')
    .matches(/[\W_]/).withMessage('Password must include at least one special character');

const registerValidation = [
    body('name').optional().trim().isLength({ min: 2 }).withMessage('Name too short'),
    body('email').isEmail().withMessage('Valid email required').normalizeEmail(),
    passwordRules
];

const loginValidation = [
    body('identifier').exists().withMessage('Identifier required').trim().escape(),
    body('password').exists().withMessage('Password required')
];

const changePasswordValidation = [
    body('oldPassword').exists().withMessage('Old password required'),
    body('newPassword')
        .isLength({ min: 10 }).withMessage('New password must be at least 10 characters')
        .matches(/[A-Z]/).withMessage('New password must include an uppercase letter')
        .matches(/[a-z]/).withMessage('New password must include a lowercase letter')
        .matches(/\d/).withMessage('New password must include a number')
        .matches(/[\W_]/).withMessage('New password must include a special character')
];

const forgotValidation = [
    body('identifier').exists().withMessage('Identifier required').trim().escape()
];

const resetValidation = [
    body('token').exists().withMessage('Reset token required'),
    body('newPassword').isLength({ min: 10 }).withMessage('New password must be at least 10 characters')
];

const verifyEmailValidation = [
    body('token').exists().withMessage('Verification token required')
];

module.exports = {
    registerValidation,
    loginValidation,
    changePasswordValidation,
    forgotValidation,
    resetValidation,
    verifyEmailValidation
};
