const fs = require('fs');
const mysql = require('mysql2/promise');

const pool = mysql.createPool({
  uri: process.env.MYSQL_URL,
  connectionLimit: 10,
  ssl: {
    ca: fs.readFileSync('/etc/ssl/certs/mysql-ca.pem'),
    rejectUnauthorized: true,
  },
});

module.exports = {
  query: (sql, params) => pool.execute(sql, params).then(([rows]) => rows),
};
