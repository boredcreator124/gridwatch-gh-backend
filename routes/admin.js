module.exports = function registerAdminRoutes(app, { pool, authenticate, requireAdmin, validId }) {
    app.put('/api/reports/:id/verify', authenticate, requireAdmin, async (req, res) => {
        if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid report id' });
        const result = await pool.query(
            'UPDATE reports SET verified = TRUE WHERE id = $1 RETURNING id, verified',
            [req.params.id]
        );
        if (!result.rows[0]) return res.status(404).json({ error: 'Report not found' });
        return res.json({ report: result.rows[0] });
    });

    app.delete('/api/reports/:id', authenticate, requireAdmin, async (req, res) => {
        if (!validId(req.params.id)) return res.status(400).json({ error: 'Invalid report id' });
        const result = await pool.query(
            'DELETE FROM reports WHERE id = $1 RETURNING id',
            [req.params.id]
        );
        if (!result.rowCount) return res.status(404).json({ error: 'Report not found' });
        return res.json({ message: 'Report deleted' });
    });

    app.get('/api/admin/metrics', authenticate, requireAdmin, async (_req, res) => {
        const result = await pool.query(
            `SELECT
                (SELECT COUNT(*)::int FROM reports) AS "totalReports",
                (SELECT COUNT(*)::int FROM users) AS "registeredUsers",
                (SELECT COUNT(DISTINCT LOWER(area))::int FROM reports
                 WHERE status IN ('Outage', 'Low Voltage / Fluctuating')
                   AND created_at >= NOW() - INTERVAL '24 hours')
                    AS "activeOutageAreas"`
        );
        return res.json(result.rows[0]);
    });
};
