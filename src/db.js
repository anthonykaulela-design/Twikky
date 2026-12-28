const mysql = require('mysql2/promise');

const useSsl =
  String(process.env.DB_SSL || '').toLowerCase() === 'true' ||
  Boolean(process.env.TIDB_ENABLE_SSL);

const pool = mysql.createPool({
  host: process.env.DB_HOST || process.env.TIDB_HOST,
  port: Number(process.env.DB_PORT || process.env.TIDB_PORT || 4000),
  user: process.env.DB_USER || process.env.TIDB_USER,
  password: process.env.DB_PASSWORD || process.env.TIDB_PASSWORD,
  database: process.env.DB_NAME || process.env.TIDB_DATABASE,
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0,
  ...(useSsl
    ? {
        ssl: {
          minVersion: 'TLSv1.2',
          rejectUnauthorized: true,
        },
      }
    : {}),
});

module.exports = pool;