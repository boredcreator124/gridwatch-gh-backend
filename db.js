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
    || process.env.NODE_ENV === 'production'
    || /([?&]sslmode=require|[?&]sslmode=no-verify)/i.test(databaseUrl);

const pool = new Pool({
    connectionString: databaseUrl,
    ...(sslRequired ? { ssl: { rejectUnauthorized: false } } : {})
});

module.exports = pool;