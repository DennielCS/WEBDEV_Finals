const { Pool } = require('pg');

const pool = new Pool({
    user: 'your_db_user',       // <--- CHANGE THIS
    host: 'localhost',
    database: 'friends_api_db', // <--- CHANGE THIS
    password: 'your_db_password', // <--- CHANGE THIS
    port: 5432,
});

module.exports = {
    query: (text, params) => pool.query(text, params),
};
