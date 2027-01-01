const mysql = require('mysql2/promise');

const pool = mysql.createPool({
  uri: process.env.MYSQL_URL,
  connectionLimit: 10,
  ssl: { rejectUnauthorized: false },
});

module.exports = {
  query: (sql, params) => pool.execute(sql, params).then(([rows]) => rows),
};
