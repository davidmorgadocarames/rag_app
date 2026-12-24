// bac-js-03
app.post("/api/grant", (req: Request, res: Response) => {
// ruleid: broken-access-control-client-supplied-role-javascript
  if (req.body.role === "admin") {
    grantAccess(req.body.userId);
  }
  res.sendStatus(204);
});

// ok: broken-access-control-client-supplied-role-javascript
app.post("/api/grant", requireAdmin, (req: Request, res: Response) => {
  // req.user.role comes from the verified session, never the request body
  grantAccess(req.body.userId);
  res.sendStatus(204);
});
