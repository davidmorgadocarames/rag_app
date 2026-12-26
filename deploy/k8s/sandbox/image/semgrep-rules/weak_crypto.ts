// crypto-js-03
function encrypt(key: Buffer, data: Buffer): Buffer {
// ruleid: weak-crypto-primitive-javascript
  const cipher = crypto.createCipheriv("des-ecb", key, null);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

// ok: weak-crypto-primitive-javascript
function encrypt(key: Buffer, data: Buffer): { iv: Buffer; tag: Buffer; data: Buffer } {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const out = Buffer.concat([cipher.update(data), cipher.final()]);
  return { iv, tag: cipher.getAuthTag(), data: out };
}

// crypto-js-05
function encrypt(key: Buffer, data: Buffer): Buffer {
// ruleid: weak-crypto-primitive-javascript
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

// ok: weak-crypto-primitive-javascript
function encrypt(key: Buffer, data: Buffer): { iv: Buffer; tag: Buffer; data: Buffer } {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const out = Buffer.concat([cipher.update(data), cipher.final()]);
  return { iv, tag: cipher.getAuthTag(), data: out };
}
