const express = require('express');
const bcrypt = require('bcrypt');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const pool = require('./db');
const registerCommunityRoutes = require('./routes/community');
const registerAdminRoutes = require('./routes/admin');

const app = express();
const jwtSecret = process.env.JWT_SECRET;
const sessionCookieName = 'gridwatch_session';
const sessionCookieOptions = {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    path: '/api'
};
const reportStatuses = ['Power On', 'Outage', 'Low Voltage / Fluctuating'];
const backupSetups = ['Inverter', 'Solar', 'Power bank', 'None', 'Other'];
const allowedOrigins = new Set((process.env.CORS_ORIGINS
    || 'http://127.0.0.1:5500,http://localhost:5500,http://127.0.0.1:5501,http://localhost:5501,https://boredcreator124.github.io')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean));

app.disable('x-powered-by');
app.use(cors({
    origin(origin, callback) {
        if (!origin) return callback(null, true);
        if (allowedOrigins.has(origin)) return callback(null, true);
        if (/^https:\/\/[a-z0-9-]+\.github\.io$/i.test(origin)) return callback(null, true);
        if (/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) return callback(null, true);
        return callback(new Error('Origin is not allowed by CORS'));
    },
    credentials: true
}));
app.use(express.json({ limit: '100kb' }));

function cleanString(value, maxLength) {
    if (typeof value !== 'string') return null;
    const trimmed = value.trim();
    return trimmed && trimmed.length <= maxLength ? trimmed : null;
}

function cleanOptionalString(value, maxLength) {
    if (typeof value !== 'string') return null;
    const trimmed = value.trim();
    return trimmed.length <= maxLength ? trimmed : null;
}

function publicUser(user) {
    return {
        id: user.id,
        name: user.name,
        username: user.username,
        email: user.email,
        area: user.area,
        backup: user.backup_setup,
        role: user.role
    };
}

function createToken(user) {
    if (!jwtSecret) throw new Error('JWT_SECRET is not set in the environment');
    return jwt.sign({ sub: String(user.id) }, jwtSecret, { expiresIn: '7d' });
}

function getRequestToken(req) {
    const authorization = req.get('authorization') || '';
    if (authorization.startsWith('Bearer ')) return authorization.slice(7);
    const cookie = (req.get('cookie') || '').split(';')
        .map((part) => part.trim())
        .find((part) => part.startsWith(sessionCookieName + '='));
    return cookie ? cookie.slice(sessionCookieName.length + 1) : '';
}

function sendUserSession(res, user, status = 200) {
    const token = createToken(user);
    res.cookie(sessionCookieName, token, Object.assign({}, sessionCookieOptions, {
        maxAge: 7 * 24 * 60 * 60 * 1000
    }));
    return res.status(status).json({ user: publicUser(user), token: token });
}

function authenticate(req, res, next) {
    const token = getRequestToken(req);
    if (!token || !jwtSecret) {
        res.clearCookie(sessionCookieName, sessionCookieOptions);
        return res.status(401).json({ error: 'Authentication required' });
    }

    try {
        const payload = jwt.verify(token, jwtSecret);
        req.authUserId = payload.sub;
        return next();
    } catch (_error) {
        res.clearCookie(sessionCookieName, sessionCookieOptions);
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
}

async function requireAdmin(req, res, next) {
    const result = await pool.query(
        'SELECT role FROM users WHERE id = $1',
        [req.authUserId]
    );
    if (result.rows[0]?.role !== 'admin') {
        return res.status(403).json({ error: 'Administrator access required' });
    }
    req.authRole = 'admin';
    return next();
}

function validEmail(value) {
    return typeof value === 'string'
        && value.length <= 254
        && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim());
}

function validUsername(value) {
    return typeof value === 'string'
        && /^[a-z0-9][a-z0-9._@+-]{1,252}[a-z0-9]$/.test(value);
}

function validPassword(value) {
    return typeof value === 'string'
        && value.length >= 8
        && Buffer.byteLength(value, 'utf8') <= 72;
}

function optionalAuthentication(req, res, next) {
    const token = getRequestToken(req);
    if (!token) return next();
    if (!jwtSecret) {
        res.clearCookie(sessionCookieName, sessionCookieOptions);
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
    try {
        req.authUserId = jwt.verify(token, jwtSecret).sub;
        return next();
    } catch (_error) {
        res.clearCookie(sessionCookieName, sessionCookieOptions);
        return res.status(401).json({ error: 'Invalid or expired token' });
    }
}

function validId(value) {
    return typeof value === 'string' && /^[1-9]\d*$/.test(value);
}

app.get('/api/health', async (_req, res) => {
    await pool.query('SELECT 1');
    return res.json({ status: 'ok' });
});

app.post('/api/auth/register', async (req, res) => {
    const name = cleanString(req.body?.name, 100);
    const username = cleanString(req.body?.username, 254)?.toLowerCase();
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = req.body?.password;
    const area = cleanString(req.body?.area, 120);
    const backup = cleanString(req.body?.backup, 40);

    if (!name || !validUsername(username) || !validEmail(email) || !validPassword(password)
        || !area || !backupSetups.includes(backup)) {
        return res.status(400).json({
            error: 'Provide a valid name, username (3-254 characters), email, password (8-72 bytes), area, and backup setup'
        });
    }

    try {
        const conflicts = await pool.query(
            `SELECT
                 EXISTS (SELECT 1 FROM users WHERE LOWER(username) = $1 OR LOWER(email) = $1) AS username_taken,
                 EXISTS (SELECT 1 FROM users WHERE LOWER(username) = $2 OR LOWER(email) = $2) AS email_taken`,
            [username, email]
        );
        if (conflicts.rows[0].username_taken) {
            return res.status(409).json({ error: 'That username is already taken' });
        }
        if (conflicts.rows[0].email_taken) {
            return res.status(409).json({ error: 'An account with that email already exists' });
        }

        const passwordHash = await bcrypt.hash(password, 12);
        const result = await pool.query(
            `INSERT INTO users (name, username, email, password_hash, area, backup_setup)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING id, name, username, email, area, backup_setup, role`,
            [name, username, email, passwordHash, area, backup]
        );
        const user = result.rows[0];
        return sendUserSession(res, user, 201);
    } catch (error) {
        if (error.code === '23505') {
            if (error.constraint === 'users_username_lower_unique_idx') {
                return res.status(409).json({ error: 'That username is already taken' });
            }
            return res.status(409).json({ error: 'An account with that email already exists' });
        }
        throw error;
    }
});

app.post('/api/auth/login', async (req, res) => {
    const suppliedIdentifier = req.body?.username ?? req.body?.identifier ?? req.body?.email;
    const identifier = typeof suppliedIdentifier === 'string'
        ? suppliedIdentifier.trim().toLowerCase()
        : '';
    const password = req.body?.password;
    if ((!validUsername(identifier) && !validEmail(identifier))
        || typeof password !== 'string' || !password || Buffer.byteLength(password, 'utf8') > 72) {
        return res.status(400).json({ error: 'A valid username or email and password are required' });
    }

    const result = await pool.query(
        'SELECT * FROM users WHERE username = $1 OR email = $1',
        [identifier]
    );
    const user = result.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
        return res.status(401).json({ error: 'Username/email or password is incorrect' });
    }
    return sendUserSession(res, user);
});

app.post('/api/auth/logout', (_req, res) => {
    res.clearCookie(sessionCookieName, sessionCookieOptions);
    return res.json({ message: 'Logged out' });
});

app.get('/api/auth/me', authenticate, async (req, res) => {
    const result = await pool.query(
        'SELECT id, name, username, email, area, backup_setup, role FROM users WHERE id = $1',
        [req.authUserId]
    );
    if (!result.rows[0]) return res.status(401).json({ error: 'Account no longer exists' });
    return res.json({ user: publicUser(result.rows[0]) });
});

app.put('/api/users/me', authenticate, async (req, res) => {
    const name = cleanString(req.body?.name, 100);
    const area = cleanString(req.body?.area, 120);
    const backup = cleanString(req.body?.backup, 40);
    if (!name || !area || !backupSetups.includes(backup)) {
        return res.status(400).json({ error: 'Provide a valid name, area, and backup setup' });
    }

    const result = await pool.query(
        `UPDATE users SET name = $1, area = $2, backup_setup = $3
         WHERE id = $4
         RETURNING id, name, username, email, area, backup_setup, role`,
        [name, area, backup, req.authUserId]
    );
    if (!result.rows[0]) return res.status(404).json({ error: 'Account not found' });
    return res.json({ user: publicUser(result.rows[0]) });
});

registerCommunityRoutes(app, {
    pool,
    authenticate,
    optionalAuthentication,
    requireAdmin,
    cleanString,
    cleanOptionalString,
    validId,
    reportStatuses
});
registerAdminRoutes(app, { pool, authenticate, requireAdmin, validId });

app.use((_req, res) => res.status(404).json({ error: 'Not found' }));

app.use((error, _req, res, _next) => {
    if (error.type === 'entity.parse.failed') {
        return res.status(400).json({ error: 'Invalid JSON payload' });
    }
    console.error('Unhandled API error:', error.message);
    return res.status(500).json({ error: 'Internal server error' });
});

module.exports = app;
