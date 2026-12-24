// trav-js-01
app.get("/files/:name", (req, res) => {
// ruleid: path-traversal-unchecked-join-javascript
  res.sendFile(path.join(__dirname, "files", req.params.name));
});

// ok: path-traversal-unchecked-join-javascript
app.get("/files/:name", (req, res) => {
  const base = path.resolve(__dirname, "files");
  const target = path.resolve(base, req.params.name);
  if (!target.startsWith(base + path.sep)) return res.sendStatus(400);
  res.sendFile(target);
});

// trav-js-02
function readUpload(req, cb) {
// ruleid: path-traversal-unchecked-join-javascript
  fs.readFile("./uploads/" + req.query.file, cb);
}

// ok: path-traversal-unchecked-join-javascript
function readUpload(req, cb) {
  const base = path.resolve("./uploads");
  const target = path.resolve(base, req.query.file);
  if (!target.startsWith(base + path.sep)) return cb(new Error("invalid path"));
  fs.readFile(target, cb);
}

// trav-js-04
function extractUpload(zipPath, destDir) {
  const zip = new AdmZip(zipPath);
// ruleid: path-traversal-unchecked-join-javascript
  zip.extractAllTo(destDir, true);
}

// ok: path-traversal-unchecked-join-javascript
function extractUpload(zipPath, destDir) {
  const base = path.resolve(destDir);
  const zip = new AdmZip(zipPath);
  for (const entry of zip.getEntries()) {
    const target = path.resolve(base, entry.entryName);
    if (!target.startsWith(base + path.sep)) {
      throw new Error("unsafe archive member: " + entry.entryName);
    }
  }
  zip.extractAllTo(destDir, true);
}
