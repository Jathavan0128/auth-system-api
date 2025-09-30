
The .env file contains the same keys with their respective values

MONGO_URI=
ACCESS_TOKEN_SECRET=
REFRESH_TOKEN_SECRET=
PORT=5000



============================================================
AUTH SYSTEM API (JWT + Express + MongoDB)
============================================================

BASE URL: http://localhost:5000/api/auth

----------------------------------------------------------------
1. REGISTER
----------------------------------------------------------------
POST /register
Description: Create a new user and issue a stub email verification token.

Request Body (JSON):
{
  "name": "Alice",
  "email": "alice@example.com",
  "password": "StPass12345!"
}

Response:
Status: 201 Created
{
  "message": "Registered. Check email for verification token (stubbed)."
}

Notes:
- Passwords are hashed using bcrypt.
- Email verification token is logged to console (stub).
- Returns HTTP 409 if email already exists.

----------------------------------------------------------------
2. VERIFY EMAIL
----------------------------------------------------------------
POST /verify-email
Description: Mark user email as verified.

Request Body (JSON):
{
  "token": "verification-token-from-register"
}

Response:
Status: 200 OK
{
  "message": "Email verified"
}

Notes:
- Token must be valid and not expired.

----------------------------------------------------------------
3. LOGIN
----------------------------------------------------------------
POST /login
Description: Authenticate user, returns access + refresh tokens.

Request Body (JSON):
{
  "identifier": "alice@example.com",
  "password": "StrongPass123!"
}

Response:
Status: 200 OK
{
  "accessToken": "jwt-access-token"
}

Notes:
- Refresh token stored in HttpOnly cookie.
- Returns 401 for invalid credentials.

----------------------------------------------------------------
4. REFRESH TOKEN
----------------------------------------------------------------
POST /refresh
Description: Rotate refresh token and get new access token.

Request:
- Cookie: refreshToken=<jwt-refresh-token>

Response:
Status: 200 OK
{
  "accessToken": "new-jwt-access-token"
}

Notes:
- Old refresh token is revoked automatically.

----------------------------------------------------------------
5. LOGOUT
----------------------------------------------------------------
POST /logout
Description: Revoke current refresh token and clear cookie.

Request:
- Cookie: refreshToken=<jwt-refresh-token>

Response:
Status: 200 OK
{
  "message": "Logged out"
}

----------------------------------------------------------------
6. GET PROFILE
----------------------------------------------------------------
GET /me
Description: Retrieve current user profile.

Headers:
Authorization: Bearer <accessToken>

Response:
Status: 200 OK
{
  "_id": "user-id",
  "name": "Alice",
  "email": "alice@example.com",
  "role": "user",
  "isEmailVerified": true,
  "createdAt": "2025-09-30T07:00:00.000Z"
}

----------------------------------------------------------------
7. UPDATE PROFILE
----------------------------------------------------------------
PATCH /me
Description: Update mutable profile fields (name, etc.).

Headers:
Authorization: Bearer <accessToken>

Request Body (JSON):
{
  "name": "Alice Johnson"
}

Response:
Status: 200 OK
{
  "_id": "user-id",
  "name": "Alice Johnson",
  "email": "alice@example.com",
  "role": "user",
  "isEmailVerified": true
}

----------------------------------------------------------------
8. CHANGE PASSWORD
----------------------------------------------------------------
PATCH /password
Description: Change password and revoke all existing refresh tokens.

Headers:
Authorization: Bearer <accessToken>

Request Body (JSON):
{
  "oldPassword": "OldPass123!",
  "newPassword": "NewPass456!"
}

Response:
Status: 200 OK
{
  "message": "Password updated successfully"
}

----------------------------------------------------------------
9. FORGOT PASSWORD
----------------------------------------------------------------
POST /forgot-password
Description: Request password reset (stub).

Request Body (JSON):
{
  "identifier": "alice@example.com"
}

Response:
Status: 200 OK
{
  "message": "If the account exists, you will receive reset instructions."
}

Notes:
- Token logged to console (stub).
- Prevents user enumeration.

----------------------------------------------------------------
10. RESET PASSWORD
----------------------------------------------------------------
POST /reset-password
Description: Reset password using token.

Request Body (JSON):
{
  "token": "reset-token-from-console",
  "newPassword": "NewPass456!"
}

Response:
Status: 200 OK
{
  "message": "Password has been reset"
}

Notes:
- All previous refresh tokens are revoked.

----------------------------------------------------------------
ERROR FORMAT
----------------------------------------------------------------
All errors follow this JSON format:
{
  "error": {
    "code": "error_code",
    "message": "Error description",
    "details": [ ...optional validation errors ]
  }
}

----------------------------------------------------------------
SECURITY NOTES
----------------------------------------------------------------
- Passwords hashed using bcrypt.
- Access tokens expire in 15 min.
- Refresh tokens expire in 7 days, rotated and revoked.
- HttpOnly cookies for refresh tokens.
- All inputs validated and sanitized.

================================================================
