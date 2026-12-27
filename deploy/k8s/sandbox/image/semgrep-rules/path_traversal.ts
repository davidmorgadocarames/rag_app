// trav-js-03
function readUserData(userId: string): Buffer {
// ruleid: path-traversal-unchecked-join-javascript
  return fs.readFileSync(`./data/${userId}.json`);
}

// ok: path-traversal-unchecked-join-javascript
function readUserData(userId: string): Buffer {
  if (!/^[A-Za-z0-9_-]+$/.test(userId)) throw new Error("invalid userId");
  return fs.readFileSync(`./data/${userId}.json`);
}

// trav-js-05
app.get("/download", (req: Request, res: Response) => {
// ruleid: path-traversal-unchecked-join-javascript
  res.download(basePath + (req.query.path as string));
});

// ok: path-traversal-unchecked-join-javascript
app.get("/download", (req: Request, res: Response) => {
  const base = path.resolve(basePath);
  const target = path.resolve(base, String(req.query.path));
  if (!target.startsWith(base + path.sep)) return res.sendStatus(400);
  res.download(target);
});
