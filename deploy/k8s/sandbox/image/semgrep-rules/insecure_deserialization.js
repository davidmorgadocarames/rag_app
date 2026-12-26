// deser-js-01
const serialize = require("node-serialize");

function loadSession(req) {
// ruleid: insecure-deserialization-unsafe-loader-javascript
  return serialize.unserialize(req.cookies.data);
}

// ok: insecure-deserialization-unsafe-loader-javascript
function loadSession(req) {
  return JSON.parse(req.cookies.data);
}

// deser-js-02
function parseConfig(req) {
// ruleid: insecure-deserialization-unsafe-loader-javascript
  return eval("(" + req.body.config + ")");
}

// ok: insecure-deserialization-unsafe-loader-javascript
function parseConfig(req) {
  return JSON.parse(req.body.config);
}

// deser-js-04
function evalInput(untrustedStr) {
// ruleid: insecure-deserialization-unsafe-loader-javascript
  return Function("return " + untrustedStr)();
}

// ok: insecure-deserialization-unsafe-loader-javascript
function evalInput(untrustedStr) {
  return JSON.parse(untrustedStr);
}
