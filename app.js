const express = require('express');
const bcrypt = require('bcrypt');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const pool = require('./db');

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

function requireAdmin(req, res, next) {
    return pool.query('SELECT role FROM users WHERE id = $1', [req.authUserId])
        .then((result) => {
            if (result.rows[0]?.role !== 'admin') {
                return res.status(403).json({ error: 'Administrator access required' });
            }
            req.authRole = 'admin';
            return next();
        })
        .catch(next);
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

app.get('/api/health', async (_req, res, next) => {
    try {
        await pool.query('SELECT 1');
        return res.json({ status: 'ok' });
    } catch (error) {
        return next(error);
    }
});

app.post('/api/auth/register', async (req, res, next) => {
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
        return next(error);
    }
});

app.post('/api/auth/login', async (req, res, next) => {
    const suppliedIdentifier = req.body?.username ?? req.body?.identifier ?? req.body?.email;
    const identifier = typeof suppliedIdentifier === 'string'
        ? suppliedIdentifier.trim().toLowerCase()
        : '';
    const password = req.body?.password;
    if ((!validUsername(identifier) && !validEmail(identifier))
        || typeof password !== 'string' || !password || Buffer.byteLength(password, 'utf8') > 72) {
        return res.status(400).json({ error: 'A valid username or email and password are required' });
    }

    try {
        const result = await pool.query(
            'SELECT * FROM users WHERE username = $1 OR email = $1',
            [identifier]
        );
        const user = result.rows[0];
        if (!user || !(await bcrypt.compare(password, user.password_hash))) {
            return res.status(401).json({ error: 'Username/email or password is incorrect' });
        }
        return sendUserSession(res, user);
    } catch (error) {
        return next(error);
    }
});

app.post('/api/auth/logout', (_req, res) => {
    res.clearCookie(sessionCookieName, sessionCookieOptions);
    return res.json({ message: 'Logged out' });
});

app.get('/api/auth/me', authenticate, async (req, res, next) => {
    try {
        const result = await pool.query(
            'SELECT id, name, username, email, area, backup_setup, role FROM users WHERE id = $1',
            [req.authUserId]
        );
        if (!result.rows[0]) return res.status(401).json({ error: 'Account no longer exists' });
        return res.json({ user: publicUser(result.rows[0]) });
    } catch (error) {
        return next(error);
    }
});

app.put('/api/users/me', authenticate, async (req, res, next) => {
    const name = cleanString(req.body?.name, 100);
    const area = cleanString(req.body?.area, 120);
    const backup = cleanString(req.body?.backup, 40);
    if (!name || !area || !backupSetups.includes(backup)) {
        return res.status(400).json({ error: 'Provide a valid name, area, and backup setup' });
    }

    try {
        const result = await pool.query(
            `UPDATE users SET name = $1, area = $2, backup_setup = $3
             WHERE id = $4
             RETURNING id, name, username, email, area, backup_setup, role`,
            [name, area, backup, req.authUserId]
        );
        if (!result.rows[0]) return res.status(404).json({ error: 'Account not found' });
        return res.json({ user: publicUser(result.rows[0]) });
    } catch (error) {
        return next(error);
    }
});

app.get('/api/reports', optionalAuthentication, async (req, res, next) => {
    const area = typeof req.query.area === 'string' ? req.query.area.trim() : '';
    const status = typeof req.query.status === 'string' ? req.query.status : '';
    const since = typeof req.query.since === 'string' ? new Date(req.query.since) : null;
    if (status && !reportStatuses.includes(status)) {
        return res.status(400).json({ error: 'Invalid report status' });
    }
    if (since && Number.isNaN(since.getTime())) {
        return res.status(400).json({ error: 'Invalid recency timestamp' });
    }

    const values = [];
    const filters = [];
    if (area) {
        values.push(area);
        filters.push(`LOWER(r.area) = LOWER($${values.length})`);
    }
    if (status) {
        values.push(status);
        filters.push(`r.status = $${values.length}`);
    }
    if (since) {
        values.push(since.toISOString());
        filters.push(`r.created_at >= $${values.length}`);
    }
    try {
        const result = await pool.query(
            `SELECT r.id, r.area, r.status, r.duration, r.notes, r.verified,
                    r.created_at AS "createdAt", u.id AS "userId", u.name AS "userName",
                    COUNT(c.user_id)::int AS confirmations,
                    EXISTS (
                        SELECT 1 FROM report_confirmations current_confirmation
                        WHERE current_confirmation.report_id = r.id
                          AND current_confirmation.user_id = $${values.length + 1}
                    ) AS "confirmedByCurrentUser"
             FROM reports r
             JOIN users u ON u.id = r.user_id
             LEFT JOIN report_confirmations c ON c.report_id = r.id
             ${filters.length ? `WHERE ${filters.join(' AND ')}` : ''}
             GROUP BY r.id, u.id
             ORDER BY r.created_at DESC`,
            [...values, req.authUserId || null]
        );
        return res.json(result.rows);
    } catch (error) {
        return next(error);
    }
});

app.post('/api/reports', authenticate, async (req, res, next) => {
    const area = cleanString(req.body?.area, 120);
    const status = req.body?.status;
    const duration = req.body?.duration === undefined ? '' : cleanString(req.body.duration, 120);
    const notes = req.body?.notes === undefined ? '' : cleanString(req.body.notes, 1000);
    if (!area || !reportStatuses.includes(status) || duration === null || notes === null) {
        return res.status(400).json({ error: 'Provide a valid area, status, duration, and notes' });
    }

    try {
        const result = await pool.query(
            `INSERT INTO reports (user_id, area, status, duration, notes)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, area, status, duration, notes, verified, created_at AS "createdAt"`,
            [req.authUserId, area, status, duration, notes]
        );
        return res.status(201).json({ report: result.rows[0] });
    } catch (error) {
        return next(error);
    }
});

app.post('/api/reports/:id/confirm', authenticate, async (req, res, next) => {
    if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid report id' });
    try {
        const result = await pool.query(
            `INSERT INTO report_confirmations (report_id, user_id)
             VALUES ($1, $2)
             ON CONFLICT (report_id, user_id) DO NOTHING
             RETURNING report_id`,
            [req.params.id, req.authUserId]
        );
        const exists = result.rowCount || (await pool.query(
            'SELECT 1 FROM reports WHERE id = $1', [req.params.id]
        )).rowCount;
        if (!exists) return res.status(404).json({ error: 'Report not found' });
        const count = await pool.query(
            'SELECT COUNT(*)::int AS confirmations FROM report_confirmations WHERE report_id = $1',
            [req.params.id]
        );
        return res.json({ reportId: req.params.id, confirmations: count.rows[0].confirmations });
    } catch (error) {
        if (error.code === '23503') return res.status(404).json({ error: 'Report not found' });
        return next(error);
    }
});

app.get('/api/areas/:area/summary', async (req, res, next) => {
    const area = cleanString(req.params.area, 120);
    if (!area) return res.status(400).json({ error: 'A valid area is required' });

    try {
        const result = await pool.query(
            `WITH area_reports AS (
                 SELECT status, created_at
                 FROM reports
                 WHERE LOWER(area) = LOWER($1)
                   AND created_at >= NOW() - INTERVAL '24 hours'
             ),
             status_counts AS (
                 SELECT status, COUNT(*) AS report_count
                 FROM area_reports
                 GROUP BY status
             )
             SELECT $1 AS area,
                    COUNT(*)::int AS "reportsLast24Hours",
                    COUNT(*) FILTER (
                        WHERE status IN ('Outage', 'Low Voltage / Fluctuating')
                    )::int AS "activeOutagesAndFluctuations",
                    (SELECT status FROM area_reports
                     ORDER BY created_at DESC LIMIT 1) AS "latestStatus",
                    (SELECT status FROM status_counts
                     ORDER BY report_count DESC, status ASC LIMIT 1) AS "mostCommonStatus"
             FROM area_reports`,
            [area]
        );
        return res.json(result.rows[0]);
    } catch (error) {
        return next(error);
    }
});

app.get('/api/tips', optionalAuthentication, async (req, res, next) => {
    const category = typeof req.query.category === 'string' ? req.query.category.trim() : '';
    const search = typeof req.query.search === 'string' ? req.query.search.trim() : '';
    const bookmarkedOnly = req.query.bookmarked === 'true';
    if (bookmarkedOnly && !req.authUserId) {
        return res.status(401).json({ error: 'Sign in to view bookmarked tips' });
    }
    const values = [];
    const filters = [];
    if (category) {
        values.push(category);
        filters.push(`t.category = $${values.length}`);
    }
    if (search) {
        values.push(`%${search}%`);
        filters.push(`(t.title ILIKE $${values.length} OR t.body ILIKE $${values.length})`);
    }
    if (bookmarkedOnly) {
        values.push(req.authUserId);
        filters.push(`EXISTS (
            SELECT 1 FROM tip_bookmarks b
            WHERE b.tip_id = t.id AND b.user_id = $${values.length}
        )`);
    }
    try {
        const result = await pool.query(
            `SELECT t.id, t.category, t.title, t.body,
                    EXISTS (
                        SELECT 1 FROM tip_bookmarks b
                        WHERE b.tip_id = t.id AND b.user_id = $${values.length + 1}
                    ) AS bookmarked
             FROM tips t
             ${filters.length ? `WHERE ${filters.join(' AND ')}` : ''}
             ORDER BY t.category, t.title`,
            [...values, req.authUserId || null]
        );
        return res.json(result.rows);
    } catch (error) {
        return next(error);
    }
});

app.post('/api/tips/:id/bookmark', authenticate, async (req, res, next) => {
    if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid tip id' });
    try {
        const existing = await pool.query(
            'DELETE FROM tip_bookmarks WHERE user_id = $1 AND tip_id = $2 RETURNING tip_id',
            [req.authUserId, req.params.id]
        );
        if (existing.rowCount) return res.json({ bookmarked: false });

        const inserted = await pool.query(
            `INSERT INTO tip_bookmarks (user_id, tip_id)
             VALUES ($1, $2)
             ON CONFLICT (user_id, tip_id) DO NOTHING
             RETURNING tip_id`,
            [req.authUserId, req.params.id]
        );
        if (!inserted.rowCount) return res.status(404).json({ error: 'Tip not found' });
        return res.json({ bookmarked: true });
    } catch (error) {
        if (error.code === '23503') return res.status(404).json({ error: 'Tip or account not found' });
        return next(error);
    }
});

app.get('/api/advisories', async (req, res, next) => {
    try {
        const area = typeof req.query.area === 'string' ? req.query.area.trim() : '';
        const values = area ? [area] : [];
        const result = await pool.query(
            `SELECT id, area, message, created_at AS "createdAt", updated_at AS "updatedAt"
             FROM advisories
             ${area ? "WHERE area = '' OR LOWER(area) = LOWER($1)" : ''}
             ORDER BY created_at DESC`,
            values
        );
        return res.json(result.rows);
    } catch (error) {
        return next(error);
    }
});

app.post('/api/advisories', authenticate, requireAdmin, async (req, res, next) => {
    const area = cleanOptionalString(req.body?.area === undefined ? '' : req.body.area, 120);
    const message = cleanString(req.body?.message, 2000);
    if (area === null || !message) return res.status(400).json({ error: 'Provide a valid area and message' });
    try {
        const result = await pool.query(
            `INSERT INTO advisories (area, message, created_by)
             VALUES ($1, $2, $3)
             RETURNING id, area, message, created_at AS "createdAt", updated_at AS "updatedAt"`,
            [area, message, req.authUserId]
        );
        return res.status(201).json({ advisory: result.rows[0] });
    } catch (error) {
        return next(error);
    }
});

app.put('/api/advisories/:id', authenticate, requireAdmin, async (req, res, next) => {
    if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid advisory id' });
    const area = cleanOptionalString(req.body?.area === undefined ? '' : req.body.area, 120);
    const message = cleanString(req.body?.message, 2000);
    if (area === null || !message) return res.status(400).json({ error: 'Provide a valid area and message' });
    try {
        const result = await pool.query(
            `UPDATE advisories SET area = $1, message = $2, updated_at = NOW()
             WHERE id = $3
             RETURNING id, area, message, created_at AS "createdAt", updated_at AS "updatedAt"`,
            [area, message, req.params.id]
        );
        if (!result.rows[0]) return res.status(404).json({ error: 'Advisory not found' });
        return res.json({ advisory: result.rows[0] });
    } catch (error) {
        return next(error);
    }
});

app.delete('/api/advisories/:id', authenticate, requireAdmin, async (req, res, next) => {
    if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid advisory id' });
    try {
        const result = await pool.query('DELETE FROM advisories WHERE id = $1 RETURNING id', [req.params.id]);
        if (!result.rowCount) return res.status(404).json({ error: 'Advisory not found' });
        return res.json({ message: 'Advisory deleted' });
    } catch (error) {
        return next(error);
    }
});

app.put('/api/reports/:id/verify', authenticate, requireAdmin, async (req, res, next) => {
    if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid report id' });
    try {
        const result = await pool.query(
            'UPDATE reports SET verified = TRUE WHERE id = $1 RETURNING id, verified',
            [req.params.id]
        );
        if (!result.rows[0]) return res.status(404).json({ error: 'Report not found' });
        return res.json({ report: result.rows[0] });
    } catch (error) {
        return next(error);
    }
});

app.delete('/api/reports/:id', authenticate, requireAdmin, async (req, res, next) => {
    if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid report id' });
    try {
        const result = await pool.query('DELETE FROM reports WHERE id = $1 RETURNING id', [req.params.id]);
        if (!result.rowCount) return res.status(404).json({ error: 'Report not found' });
        return res.json({ message: 'Report deleted' });
    } catch (error) {
        return next(error);
    }
});

app.get('/api/admin/metrics', authenticate, requireAdmin, async (_req, res, next) => {
    try {
        const result = await pool.query(
            `SELECT
                (SELECT COUNT(*)::int FROM reports) AS "totalReports",
                (SELECT COUNT(*)::int FROM users) AS "registeredUsers",
                (SELECT COUNT(DISTINCT LOWER(area))::int FROM reports
                 WHERE status = 'Outage' AND created_at >= NOW() - INTERVAL '24 hours')
                    AS "activeOutageAreas"`
        );
        return res.json(result.rows[0]);
    } catch (error) {
        return next(error);
    }
});

app.use((_req, res) => res.status(404).json({ error: 'Not found' }));

app.use((error, _req, res, _next) => {
    if (error.type === 'entity.parse.failed') {
        return res.status(400).json({ error: 'Invalid JSON payload' });
    }
    console.error('Unhandled API error:', error.message);
    return res.status(500).json({ error: 'Internal server error' });
});

module.exports = app;
