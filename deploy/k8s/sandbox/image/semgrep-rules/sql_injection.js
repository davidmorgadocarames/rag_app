// sqli-js-01
async function findUser(conn, userId) {
// ruleid: sql-injection-dynamic-query-javascript
  return conn.query(`SELECT * FROM users WHERE id = ${userId}`);
}

// ok: sql-injection-dynamic-query-javascript
async function findUser(conn, userId) {
  return conn.query("SELECT * FROM users WHERE id = ?", [userId]);
}

// sqli-js-03
function notesByOwner(db, owner, cb) {
// ruleid: sql-injection-dynamic-query-javascript
  db.all("SELECT * FROM notes WHERE owner = '" + owner + "'", cb);
}

// ok: sql-injection-dynamic-query-javascript
function notesByOwner(db, owner, cb) {
  db.all("SELECT * FROM notes WHERE owner = ?", [owner], cb);
}

// sqli-js-04
async function cartsForUser(sequelize, userId) {
// ruleid: sql-injection-dynamic-query-javascript
  return sequelize.query("SELECT * FROM carts WHERE user_id = " + userId);
}

// ok: sql-injection-dynamic-query-javascript
async function cartsForUser(sequelize, userId) {
  return sequelize.query(
    "SELECT * FROM carts WHERE user_id = :userId",
    { replacements: { userId } }
  );
}
