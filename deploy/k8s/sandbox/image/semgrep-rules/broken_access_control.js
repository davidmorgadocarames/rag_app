// bac-js-01
// ruleid: broken-access-control-missing-middleware-javascript
app.post("/admin/users/:id/delete", deleteUser);

// ok: broken-access-control-missing-middleware-javascript
app.post("/admin/users/:id/delete", requireAdmin, deleteUser);

// bac-js-02
// ruleid: broken-access-control-missing-middleware-javascript
app.get("/api/orders/:id", (req, res) => {
  res.json(db.getOrder(req.params.id));
});

// ok: broken-access-control-missing-middleware-javascript
app.get("/api/orders/:id", requireAuth, (req, res) => {
  const order = db.getOrder(req.params.id);
  if (!order || order.userId !== req.user.id) return res.sendStatus(403);
  res.json(order);
});

// bac-js-04
// ruleid: broken-access-control-missing-middleware-javascript
app.delete("/files/:id", (req, res) => {
  fs.unlinkSync(fileStore.path(req.params.id));
  res.sendStatus(204);
});

// ok: broken-access-control-missing-middleware-javascript
app.delete("/files/:id", requireAuth, (req, res) => {
  if (fileStore.ownerOf(req.params.id) !== req.user.id) return res.sendStatus(403);
  fs.unlinkSync(fileStore.path(req.params.id));
  res.sendStatus(204);
});
