const fs = require('fs');
const path = require('path');
const bcrypt = require('bcrypt');
const pool = require('./db');
const app = require('./app');

const port = Number(process.env.PORT) || 3001;
const seedTips = [
    ['Safety', 'Protect electronics from surges', 'Unplug sensitive devices during an outage and wait briefly after power returns before reconnecting them.'],
    ['Safety', 'Use generators outdoors', 'Keep fuel-powered generators outside and far from doors or windows to reduce the risk of carbon monoxide poisoning.'],
    ['Outage preparation', 'Keep essentials ready', 'Keep a charged torch, power bank, and emergency contact numbers where household members can find them.'],
    ['Outage preparation', 'Keep the fridge closed', 'During an outage, limit opening the refrigerator and freezer to help food stay cold for longer.'],
    ['Energy saving', 'Switch off unused appliances', 'Turn off lights and appliances that are not in use, especially before leaving home.'],
    ['Energy saving', 'Choose efficient lighting', 'Use energy-efficient bulbs and make the most of daylight when it is available.']
];

async function initializeDatabase() {
    const adminEmail = process.env.ADMIN_EMAIL?.trim().toLowerCase();
    const adminPassword = process.env.ADMIN_PASSWORD;
    if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
        throw new Error('Set JWT_SECRET to at least 32 characters');
    }
    const adminConfigured = Boolean(adminEmail || adminPassword);
    const validAdminConfig = Boolean(adminEmail
        && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(adminEmail)
        && adminPassword
        && adminPassword.length >= 12);

    const schema = fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');
    await pool.query(schema);

    for (const [category, title, body] of seedTips) {
        await pool.query(
            'INSERT INTO tips (category, title, body) VALUES ($1, $2, $3) ON CONFLICT (title) DO NOTHING',
            [category, title, body]
        );
    }

    if (adminConfigured && !validAdminConfig) {
        console.warn('Skipping admin account setup: provide a valid ADMIN_EMAIL and an ADMIN_PASSWORD of at least 12 characters.');
        return;
    }
    if (!validAdminConfig) return;

    const passwordHash = await bcrypt.hash(adminPassword, 12);
    await pool.query(
        `INSERT INTO users (name, username, email, password_hash, area, backup_setup, role)
         VALUES ('GRIDWATCH Admin', 'gridwatch_admin', $1, $2, 'East Legon', 'Solar', 'admin')
         ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash, role = 'admin'`,
        [adminEmail, passwordHash]
    );
}

if (require.main === module) {
    initializeDatabase()
        .then(() => {
            app.listen(port, '0.0.0.0', () => {
                console.log(`GRIDWATCH API is running on port ${port}`);
            });
        })
        .catch(async (error) => {
            console.error('Backend startup failed:', error.message);
            await pool.end();
            process.exitCode = 1;
        });
}

module.exports = { app, initializeDatabase };
