// crypto-js-01
function storePassword(password) {
// ruleid: weak-crypto-primitive-javascript
  return crypto.createHash("md5").update(password).digest("hex");
}

// ok: weak-crypto-primitive-javascript
const bcrypt = require("bcrypt");

async function storePassword(password) {
  return bcrypt.hash(password, 12);
}

// crypto-js-02
function resetToken() {
// ruleid: weak-crypto-primitive-javascript
  return Math.random().toString(36).slice(2);
}

// ok: weak-crypto-primitive-javascript
function resetToken() {
  return crypto.randomBytes(32).toString("hex");
}

// crypto-js-04
function signature(token) {
// ruleid: weak-crypto-primitive-javascript
  return crypto.createHash("sha1").update(token).digest("hex");
}

// ok: weak-crypto-primitive-javascript
function signature(token, secret) {
  return crypto.createHmac("sha256", secret).update(token).digest("hex");
}
