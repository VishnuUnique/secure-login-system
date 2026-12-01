# Secure Login System

A small full-stack login web app built to match the supplied task requirements.

## Features

- User registration and login.
- Passwords hashed with **bcrypt** (12 salt rounds); plaintext passwords are never stored.
- Input validation for names, email addresses and password rules.
- SQL injection protection using prepared statements (`?` placeholders) with SQLite.
- Session-based authentication, session ID regeneration after successful login, HTTP-only cookies and logout.
- Login and registration rate limits.
- CSRF token validation on state-changing form submissions.
- Optional authenticator-app two-factor authentication (TOTP) with QR-code setup.
- Security headers via Helmet.

## Requirements

- Node.js 20 or later
- npm

## Run locally

1. Open a terminal in this project folder.
2. Install dependencies:

   ```bash
   npm install
   ```

3. Copy `.env.example` to `.env`.
4. Replace `SESSION_SECRET` with a long random secret (at least 32 characters).
5. Start the server:

   ```bash
   npm start
   ```

6. Open `http://localhost:3000`.

The SQLite database and session database are created automatically in the `data/` folder.

## Test checklist

1. Register with a valid name, email and password.
2. Confirm that registration rejects invalid email addresses and weak passwords.
3. Log out and log back in.
4. Enter an incorrect password and confirm access is denied.
5. Open the dashboard and set up optional 2FA using an authenticator app.
6. Log out and sign in again; confirm the 2FA code is requested.
7. Log out and confirm the dashboard redirects to the login page.
8. Try submitting a form without its CSRF token; it should be rejected.

## Important deployment notes

This is an educational starter project, not a security audit or a guarantee against every attack. Before public deployment:

- Use HTTPS and set `NODE_ENV=production` so the session cookie is marked `Secure`.
- Store `SESSION_SECRET` in the hosting provider's secret manager, not in source control.
- Use a maintained production database and back it up.
- Add account recovery, email verification, monitoring and a documented recovery process for 2FA.
- Consider a managed identity provider for a real production application.
- Review dependencies and run security tests before deployment.
