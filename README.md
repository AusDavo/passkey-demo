# Passkey Demo

A minimal passkey (WebAuthn) authentication demo with **zero friction** sign-up and sign-in. No passwords, no email, no forms - just passkeys.

## Features

- **Usernameless registration** - One click to create an account with a randomly generated display name
- **Usernameless login** - One click to sign in using discoverable credentials
- **Multi-passkey support** - Add, rename, and remove passkeys from your account
- **Account deletion** - Full control over your data
- **SQLite storage** - Lightweight, file-based persistence

## How It Works

1. **Register**: Click "Create account" → Your browser prompts for biometric/PIN → Done. You're logged in.
2. **Login**: Click "Sign in" → Your browser shows available passkeys → Choose one → Done.

No usernames to remember. No passwords to forget. Your passkey IS your identity.

## Tech Stack

- [Express](https://expressjs.com/) - Node.js web framework
- [@simplewebauthn/server](https://simplewebauthn.dev/) - WebAuthn server-side library
- [better-sqlite3](https://github.com/WiseLibs/better-sqlite3) - SQLite for Node.js
- Vanilla JS frontend with [@simplewebauthn/browser](https://simplewebauthn.dev/)

## Quick Start

```bash
# Install dependencies
npm install

# Run in development mode (with auto-reload)
npm run dev

# Or run in production mode
npm start
```

Open http://localhost:3000

## Configuration

Create a `.env` file (see `.env.example`):

```bash
# Relying Party ID - must match your domain (use localhost for local dev)
RP_ID=localhost

# Display name shown during passkey registration
RP_NAME=My App

# Origin URL - must match where users access the app
ORIGIN=http://localhost:3000

# Server port
PORT=3000

# Data directory for SQLite database
DATA_DIR=./data
```

## Docker

```bash
# Build and run
docker build -t passkey-demo .
docker run -p 3000:3000 \
  -e RP_ID=yourdomain.com \
  -e RP_NAME="Your App" \
  -e ORIGIN=https://yourdomain.com \
  -v passkey-data:/app/data \
  passkey-demo
```

Or use docker-compose:

```bash
docker-compose up -d
```

## Important Notes

- **RP_ID** must exactly match the domain users access (e.g., `example.com`, not `www.example.com`)
- **ORIGIN** must include the protocol and match how users access the app
- Passkeys are bound to the RP_ID - changing it will invalidate existing credentials
- For production, use HTTPS (passkeys require secure context except on localhost)

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/register/start` | POST | Start passkey registration |
| `/api/register/complete` | POST | Complete registration |
| `/api/login/start` | POST | Start passkey authentication |
| `/api/login/complete` | POST | Complete authentication |
| `/api/me` | GET | Get current user info |
| `/api/passkeys` | GET | List user's passkeys |
| `/api/passkeys/:id` | PATCH | Rename a passkey |
| `/api/passkeys/:id` | DELETE | Remove a passkey |
| `/api/passkeys/add/start` | POST | Start adding new passkey |
| `/api/passkeys/add/complete` | POST | Complete adding passkey |
| `/api/account` | DELETE | Delete account |
| `/api/logout` | POST | Sign out |

## License

MIT
