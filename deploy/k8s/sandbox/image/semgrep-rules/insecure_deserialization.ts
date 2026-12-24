// deser-js-03
function runPayload(payload: string): unknown {
// ruleid: insecure-deserialization-unsafe-loader-javascript
  return vm.runInNewContext(payload);
}

// ok: insecure-deserialization-unsafe-loader-javascript
function runPayload(payload: string): unknown {
  return schema.parse(JSON.parse(payload));
}

// deser-js-05
function restoreSession(req: Request): Session {
// ruleid: insecure-deserialization-unsafe-loader-javascript
  return Object.assign(new Session(), JSON.parse(req.body.session));
}

// ok: insecure-deserialization-unsafe-loader-javascript
function restoreSession(req: Request): Session {
  const parsed = sessionSchema.parse(JSON.parse(req.body.session));
  const session = new Session();
  for (const key of Object.keys(parsed)) {
    if (key === "__proto__" || key === "constructor") continue;
    (session as Record<string, unknown>)[key] = parsed[key];
  }
  return session;
}
