// secret-js-01
// ruleid: hardcoded-secret-literal-assignment-javascript
const apiKey = "not a real api key only for a unit test";

function callBillingApi() {
  return fetch(BILLING_URL, { headers: { Authorization: apiKey } });
}

// ok: hardcoded-secret-literal-assignment-javascript
const apiKey = process.env.BILLING_API_KEY;

function callBillingApi() {
  return fetch(BILLING_URL, { headers: { Authorization: apiKey } });
}

// secret-js-02
// ruleid: hardcoded-secret-literal-assignment-javascript
const dbPassword = "not a real db pw only for a unit test";

function connect() {
  return createPool({ password: dbPassword });
}

// ok: hardcoded-secret-literal-assignment-javascript
const dbPassword = process.env.DB_PASSWORD;

function connect() {
  return createPool({ password: dbPassword });
}

// secret-js-05
// ruleid: hardcoded-secret-literal-assignment-javascript
const oauthClientSecret = "not a real oauth secret only for a unit test";

function tokenRequest() {
  return exchangeCode({ clientSecret: oauthClientSecret });
}

// ok: hardcoded-secret-literal-assignment-javascript
const oauthClientSecret = process.env.OAUTH_CLIENT_SECRET;

function tokenRequest() {
  return exchangeCode({ clientSecret: oauthClientSecret });
}
