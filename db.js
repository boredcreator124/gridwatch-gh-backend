const path = require('path');
const {Pool} = require('pg');
require('dotenv').config({ path: path.resolve(__dirname, '.env') });

const databaseUrl = process.env.DATABASE_URL?.trim();

if (!databaseUrl) {
    throw new Error('DATABASE_URL is not set in the environment');
}

const sslMode = (process.env.DB_SSL || '').toLowerCase();
const sslRequired = sslMode === 'true'
    || sslMode === 'require'
    || /([?&]sslmode=require|[?&]sslmode=no-verify)/i.test(databaseUrl);

const pool = new Pool({
    connectionString: databaseUrl,
    ...(sslRequired ? {
        ssl: {
            rejectUnauthorized: (process.env.DB_SSL_REJECT_UNAUTHORIZED || 'true').toLowerCase() !== 'false'
        }
    } : {})
});

module.exports = pool;