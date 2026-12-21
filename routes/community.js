module.exports = function registerCommunityRoutes(app, options) {
    const {
        pool,
        authenticate,
        optionalAuthentication,
        requireAdmin,
        cleanString,
        cleanOptionalString,
        validId,
        reportStatuses
    } = options;

    app.get('/api/reports', optionalAuthentication, async (req, res) => {
        const area = typeof req.query.area === 'string' ? req.query.area.trim() : '';
        const status = typeof req.query.status === 'string' ? req.query.status : '';
        const since = typeof req.query.since === 'string' ? new Date(req.query.since) : null;
        if (status && !reportStatuses.includes(status)) {
            return res.status(400).json({ error: 'Invalid report status' });
        }
        if (since && Number.isNaN(since.getTime())) {
            return res.status(400).json({ error: 'Invalid recency timestamp' });
        }

        const result = await pool.query(
            `SELECT r.id, r.area, r.status, r.duration, r.notes, r.verified,
                    r.created_at AS "createdAt", u.id AS "userId", u.name AS "userName",
                    COUNT(c.user_id)::int AS confirmations,
                    EXISTS (
                        SELECT 1 FROM report_confirmations current_confirmation
                        WHERE current_confirmation.report_id = r.id
                          AND current_confirmation.user_id = $4
                    ) AS "confirmedByCurrentUser"
             FROM reports r
             JOIN users u ON u.id = r.user_id
             LEFT JOIN report_confirmations c ON c.report_id = r.id
             WHERE ($1 = '' OR LOWER(r.area) = LOWER($1))
               AND ($2 = '' OR r.status = $2)
               AND ($3::timestamptz IS NULL OR r.created_at >= $3::timestamptz)
             GROUP BY r.id, u.id
             ORDER BY r.created_at DESC`,
            [area, status, since ? since.toISOString() : null, req.authUserId || null]
        );
        return res.json(result.rows);
    });

    app.post('/api/reports', authenticate, async (req, res) => {
        const area = cleanString(req.body?.area, 120);
        const status = req.body?.status;
        const duration = req.body?.duration === undefined ? '' : cleanString(req.body.duration, 120);
        const notes = req.body?.notes === undefined ? '' : cleanString(req.body.notes, 1000);
        if (!area || !reportStatuses.includes(status) || duration === null || notes === null) {
            return res.status(400).json({ error: 'Provide a valid area, status, duration, and notes' });
        }

        const result = await pool.query(
            `INSERT INTO reports (user_id, area, status, duration, notes)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, area, status, duration, notes, verified, created_at AS "createdAt"`,
            [req.authUserId, area, status, duration, notes]
        );
        return res.status(201).json({ report: result.rows[0] });
    });

    app.post('/api/reports/:id/confirm', authenticate, async (req, res) => {
        if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid report id' });
        try {
            const report = await pool.query(
                `SELECT r.id, r.area, r.created_at
                 FROM reports r
                 WHERE r.id = $1`,
                [req.params.id]
            );
            if (!report.rows[0]) return res.status(404).json({ error: 'Report not found' });

            const user = await pool.query('SELECT area FROM users WHERE id = $1', [req.authUserId]);
            if (!user.rows[0]) return res.status(401).json({ error: 'Account no longer exists' });

            const sameArea = report.rows[0].area.trim().toLowerCase() === user.rows[0].area.trim().toLowerCase();
            if (!sameArea) {
                return res.status(403).json({ error: 'You can only confirm reports in your area' });
            }

            const ageMs = Date.now() - new Date(report.rows[0].created_at).getTime();
            if (Number.isNaN(ageMs) || ageMs > 24 * 60 * 60 * 1000) {
                return res.status(400).json({ error: 'Only recent reports (last 24 hours) can be confirmed' });
            }

            await pool.query(
                `INSERT INTO report_confirmations (report_id, user_id)
                 VALUES ($1, $2)
                 ON CONFLICT (report_id, user_id) DO NOTHING`,
                [req.params.id, req.authUserId]
            );
            const count = await pool.query(
                'SELECT COUNT(*)::int AS confirmations FROM report_confirmations WHERE report_id = $1',
                [req.params.id]
            );
            return res.json({ reportId: req.params.id, confirmations: count.rows[0].confirmations });
        } catch (error) {
            if (error.code === '23503') return res.status(404).json({ error: 'Report not found' });
            throw error;
        }
    });

    app.get('/api/areas/:area/summary', async (req, res) => {
        const area = cleanString(req.params.area, 120);
        if (!area) return res.status(400).json({ error: 'A valid area is required' });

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
    });

    app.get('/api/tips', optionalAuthentication, async (req, res) => {
        const category = typeof req.query.category === 'string' ? req.query.category.trim() : '';
        const search = typeof req.query.search === 'string' ? req.query.search.trim() : '';
        const bookmarkedOnly = req.query.bookmarked === 'true';
        if (bookmarkedOnly && !req.authUserId) {
            return res.status(401).json({ error: 'Sign in to view bookmarked tips' });
        }
        const result = await pool.query(
            `SELECT t.id, t.category, t.title, t.body,
                    EXISTS (
                        SELECT 1 FROM tip_bookmarks b
                        WHERE b.tip_id = t.id AND b.user_id = $4
                    ) AS bookmarked
             FROM tips t
             WHERE ($1 = '' OR t.category = $1)
               AND ($2 = '' OR t.title ILIKE '%' || $2 || '%' OR t.body ILIKE '%' || $2 || '%')
               AND (NOT $3 OR EXISTS (
                   SELECT 1 FROM tip_bookmarks b
                   WHERE b.tip_id = t.id AND b.user_id = $4
               ))
             ORDER BY t.category, t.title`,
            [category, search, bookmarkedOnly, req.authUserId || null]
        );
        return res.json(result.rows);
    });

    app.post('/api/tips/:id/bookmark', authenticate, async (req, res) => {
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
            throw error;
        }
    });

    app.get('/api/advisories', async (req, res) => {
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
    });

    app.post('/api/advisories', authenticate, requireAdmin, async (req, res) => {
        const area = cleanOptionalString(req.body?.area === undefined ? '' : req.body.area, 120);
        const message = cleanString(req.body?.message, 2000);
        if (area === null || !message) {
            return res.status(400).json({ error: 'Provide a valid area and message' });
        }
        const result = await pool.query(
            `INSERT INTO advisories (area, message, created_by)
             VALUES ($1, $2, $3)
             RETURNING id, area, message, created_at AS "createdAt", updated_at AS "updatedAt"`,
            [area, message, req.authUserId]
        );
        return res.status(201).json({ advisory: result.rows[0] });
    });

    app.put('/api/advisories/:id', authenticate, requireAdmin, async (req, res) => {
        if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid advisory id' });
        const area = cleanOptionalString(req.body?.area === undefined ? '' : req.body.area, 120);
        const message = cleanString(req.body?.message, 2000);
        if (area === null || !message) {
            return res.status(400).json({ error: 'Provide a valid area and message' });
        }
        const result = await pool.query(
            `UPDATE advisories SET area = $1, message = $2, updated_at = NOW()
             WHERE id = $3
             RETURNING id, area, message, created_at AS "createdAt", updated_at AS "updatedAt"`,
            [area, message, req.params.id]
        );
        if (!result.rows[0]) return res.status(404).json({ error: 'Advisory not found' });
        return res.json({ advisory: result.rows[0] });
    });

    app.delete('/api/advisories/:id', authenticate, requireAdmin, async (req, res) => {
        if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid advisory id' });
        const result = await pool.query(
            'DELETE FROM advisories WHERE id = $1 RETURNING id',
            [req.params.id]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Advisory not found' });
        return res.json({ message: 'Advisory deleted' });
    });
};
