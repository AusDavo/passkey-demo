import express from 'express';
import session from 'express-session';
import crypto from 'crypto';
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import Database from 'better-sqlite3';

const app = express();

// Use data directory for persistence in Docker
import { mkdirSync } from 'fs';
const dataDir = process.env.DATA_DIR || './data';
try { mkdirSync(dataDir, { recursive: true }); } catch (e) {}
const db = new Database(`${dataDir}/passkey-demo.db`);

// Initialize database
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
  CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL,
    credential_id TEXT NOT NULL,
    public_key TEXT NOT NULL,
    counter INTEGER DEFAULT 0,
    transports TEXT,
    name TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );
`);

// Add name column if it doesn't exist (migration for existing db)
try {
  db.exec(`ALTER TABLE credentials ADD COLUMN name TEXT`);
} catch (e) {
  // Column already exists
}

// Config
const rpName = process.env.RP_NAME || 'Passkey Demo';
const rpID = process.env.RP_ID || 'localhost';
const origin = process.env.ORIGIN || 'http://localhost:3000';

// Generate a friendly random name
function generateDisplayName() {
  const adjectives = ['Swift', 'Bright', 'Calm', 'Bold', 'Quick', 'Sharp', 'Keen', 'Noble'];
  const nouns = ['Cloud', 'Stack', 'Node', 'Server', 'Byte', 'Pixel', 'Core', 'Wave'];
  const adj = adjectives[Math.floor(Math.random() * adjectives.length)];
  const noun = nouns[Math.floor(Math.random() * nouns.length)];
  const num = Math.floor(Math.random() * 1000);
  return `${adj}${noun}${num}`;
}

app.use(express.json());
app.use(express.static('public'));
app.use(session({
  secret: crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false, maxAge: 86400000 }
}));

// Start registration - no email needed
app.post('/api/register/start', async (req, res) => {
  const userId = crypto.randomBytes(16).toString('hex');
  const displayName = generateDisplayName();

  const options = await generateRegistrationOptions({
    rpName,
    rpID,
    userID: new TextEncoder().encode(userId),
    userName: displayName,
    userDisplayName: displayName,
    attestationType: 'none',
    authenticatorSelection: {
      residentKey: 'required',  // Must be discoverable for usernameless login
      userVerification: 'preferred',
    },
  });

  // Store in session
  req.session.challenge = options.challenge;
  req.session.pendingUserId = userId;
  req.session.pendingDisplayName = displayName;

  res.json(options);
});

// Complete registration
app.post('/api/register/complete', async (req, res) => {
  const { challenge, pendingUserId, pendingDisplayName } = req.session;

  if (!challenge || !pendingUserId) {
    return res.status(400).json({ error: 'Registration session expired' });
  }

  try {
    const verification = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
    });

    if (verification.verified && verification.registrationInfo) {
      const { registrationInfo } = verification;

      let credentialIdBase64, publicKeyBase64, counter;

      if (registrationInfo.credential) {
        credentialIdBase64 = registrationInfo.credential.id;
        publicKeyBase64 = Buffer.from(registrationInfo.credential.publicKey).toString('base64');
        counter = registrationInfo.credential.counter;
      } else if (registrationInfo.credentialID) {
        if (typeof registrationInfo.credentialID === 'string') {
          credentialIdBase64 = registrationInfo.credentialID;
        } else {
          credentialIdBase64 = Buffer.from(registrationInfo.credentialID).toString('base64url');
        }
        publicKeyBase64 = Buffer.from(registrationInfo.credentialPublicKey).toString('base64');
        counter = registrationInfo.counter;
      } else {
        return res.status(400).json({ error: 'Unknown credential format' });
      }

      // Create user
      db.prepare('INSERT INTO users (id, display_name) VALUES (?, ?)').run(pendingUserId, pendingDisplayName);

      // Store credential
      db.prepare(`
        INSERT INTO credentials (user_id, credential_id, public_key, counter, transports)
        VALUES (?, ?, ?, ?, ?)
      `).run(
        pendingUserId,
        credentialIdBase64,
        publicKeyBase64,
        counter || 0,
        JSON.stringify(req.body.response.transports || [])
      );

      // Clear pending data, set logged in
      delete req.session.challenge;
      delete req.session.pendingUserId;
      delete req.session.pendingDisplayName;
      req.session.loggedIn = true;
      req.session.userId = pendingUserId;
      req.session.displayName = pendingDisplayName;

      res.json({ verified: true, displayName: pendingDisplayName });
    } else {
      res.status(400).json({ error: 'Verification failed' });
    }
  } catch (error) {
    console.error(error);
    res.status(400).json({ error: error.message });
  }
});

// Start authentication - no email needed
app.post('/api/login/start', async (req, res) => {
  const options = await generateAuthenticationOptions({
    rpID,
    userVerification: 'preferred',
    // Empty allowCredentials = allow any discoverable credential for this RP
  });

  req.session.challenge = options.challenge;

  res.json(options);
});

// Complete authentication
app.post('/api/login/complete', async (req, res) => {
  const { challenge } = req.session;

  if (!challenge) {
    return res.status(400).json({ error: 'Login session expired' });
  }

  try {
    const credentialIdBase64 = req.body.id;
    const credential = db.prepare('SELECT * FROM credentials WHERE credential_id = ?').get(credentialIdBase64);

    if (!credential) {
      return res.status(400).json({ error: 'Credential not found' });
    }

    const publicKey = Buffer.from(credential.public_key, 'base64');

    const verification = await verifyAuthenticationResponse({
      response: req.body,
      expectedChallenge: challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      authenticator: {
        credentialID: Buffer.from(credential.credential_id, 'base64url'),
        credentialPublicKey: new Uint8Array(publicKey),
        counter: credential.counter,
        transports: JSON.parse(credential.transports || '[]'),
      },
    });

    if (verification.verified) {
      db.prepare('UPDATE credentials SET counter = ? WHERE id = ?')
        .run(verification.authenticationInfo.newCounter, credential.id);

      delete req.session.challenge;
      req.session.loggedIn = true;
      req.session.userId = credential.user_id;

      const user = db.prepare('SELECT display_name FROM users WHERE id = ?').get(credential.user_id);
      req.session.displayName = user.display_name;

      res.json({ verified: true, displayName: user.display_name });
    } else {
      res.status(400).json({ error: 'Verification failed' });
    }
  } catch (error) {
    console.error(error);
    res.status(400).json({ error: error.message });
  }
});

// Check auth status
app.get('/api/me', (req, res) => {
  if (req.session.loggedIn) {
    res.json({
      loggedIn: true,
      displayName: req.session.displayName
    });
  } else {
    res.json({ loggedIn: false });
  }
});

// List user's passkeys
app.get('/api/passkeys', (req, res) => {
  if (!req.session.loggedIn) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const passkeys = db.prepare(`
    SELECT id, name, created_at FROM credentials WHERE user_id = ?
  `).all(req.session.userId);

  res.json({ passkeys, canDelete: passkeys.length > 1 });
});

// Rename a passkey
app.patch('/api/passkeys/:id', (req, res) => {
  if (!req.session.loggedIn) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const passkeyId = req.params.id;
  const { name } = req.body;

  if (!name || name.trim().length === 0) {
    return res.status(400).json({ error: 'Name is required' });
  }

  const passkey = db.prepare('SELECT * FROM credentials WHERE id = ? AND user_id = ?').get(passkeyId, req.session.userId);
  if (!passkey) {
    return res.status(404).json({ error: 'Passkey not found' });
  }

  db.prepare('UPDATE credentials SET name = ? WHERE id = ?').run(name.trim(), passkeyId);

  res.json({ success: true });
});

// Start adding a new passkey
app.post('/api/passkeys/add/start', async (req, res) => {
  if (!req.session.loggedIn) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { name } = req.body;
  if (!name || name.trim().length === 0) {
    return res.status(400).json({ error: 'Passkey name is required' });
  }

  const existingCredentials = db.prepare('SELECT credential_id FROM credentials WHERE user_id = ?').all(req.session.userId);

  const options = await generateRegistrationOptions({
    rpName,
    rpID,
    userID: new TextEncoder().encode(req.session.userId),
    userName: req.session.displayName,
    userDisplayName: req.session.displayName,
    attestationType: 'none',
    excludeCredentials: existingCredentials.map(cred => ({
      id: cred.credential_id,
      transports: undefined,
    })),
    authenticatorSelection: {
      residentKey: 'required',
      userVerification: 'preferred',
    },
  });

  req.session.addPasskeyChallenge = options.challenge;
  req.session.addPasskeyName = name.trim();

  res.json(options);
});

// Complete adding a new passkey
app.post('/api/passkeys/add/complete', async (req, res) => {
  if (!req.session.loggedIn) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const { addPasskeyChallenge, addPasskeyName } = req.session;

  if (!addPasskeyChallenge) {
    return res.status(400).json({ error: 'No passkey registration in progress' });
  }

  try {
    const verification = await verifyRegistrationResponse({
      response: req.body,
      expectedChallenge: addPasskeyChallenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
    });

    if (verification.verified && verification.registrationInfo) {
      const { registrationInfo } = verification;

      let credentialIdBase64, publicKeyBase64, counter;

      if (registrationInfo.credential) {
        credentialIdBase64 = registrationInfo.credential.id;
        publicKeyBase64 = Buffer.from(registrationInfo.credential.publicKey).toString('base64');
        counter = registrationInfo.credential.counter;
      } else if (registrationInfo.credentialID) {
        if (typeof registrationInfo.credentialID === 'string') {
          credentialIdBase64 = registrationInfo.credentialID;
        } else {
          credentialIdBase64 = Buffer.from(registrationInfo.credentialID).toString('base64url');
        }
        publicKeyBase64 = Buffer.from(registrationInfo.credentialPublicKey).toString('base64');
        counter = registrationInfo.counter;
      } else {
        return res.status(400).json({ error: 'Unknown credential format' });
      }

      db.prepare(`
        INSERT INTO credentials (user_id, credential_id, public_key, counter, transports, name)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(
        req.session.userId,
        credentialIdBase64,
        publicKeyBase64,
        counter || 0,
        JSON.stringify(req.body.response.transports || []),
        addPasskeyName || null
      );

      delete req.session.addPasskeyChallenge;
      delete req.session.addPasskeyName;

      res.json({ verified: true });
    } else {
      res.status(400).json({ error: 'Verification failed' });
    }
  } catch (error) {
    console.error(error);
    res.status(400).json({ error: error.message });
  }
});

// Remove a passkey
app.delete('/api/passkeys/:id', (req, res) => {
  if (!req.session.loggedIn) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const passkeyId = req.params.id;

  // Check passkey belongs to user
  const passkey = db.prepare('SELECT * FROM credentials WHERE id = ? AND user_id = ?').get(passkeyId, req.session.userId);
  if (!passkey) {
    return res.status(404).json({ error: 'Passkey not found' });
  }

  // Check it's not the last one
  const count = db.prepare('SELECT COUNT(*) as count FROM credentials WHERE user_id = ?').get(req.session.userId);
  if (count.count <= 1) {
    return res.status(400).json({ error: 'Cannot remove your only passkey' });
  }

  db.prepare('DELETE FROM credentials WHERE id = ?').run(passkeyId);

  res.json({ success: true });
});

// Delete account
app.delete('/api/account', (req, res) => {
  if (!req.session.loggedIn) {
    return res.status(401).json({ error: 'Not authenticated' });
  }

  const userId = req.session.userId;

  // Delete credentials first
  db.prepare('DELETE FROM credentials WHERE user_id = ?').run(userId);
  // Delete user
  db.prepare('DELETE FROM users WHERE id = ?').run(userId);

  // Destroy session
  req.session.destroy();

  res.json({ success: true });
});

// Logout
app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ success: true });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Passkey demo running at http://localhost:${PORT}`);
});
