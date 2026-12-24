// xss-js-04
app.get("/hello", (req: Request, res: Response) => {
// ruleid: xss-raw-html-sink-javascript
  res.send(`<h1>${req.query.name}</h1>`);
});

// ok: xss-raw-html-sink-javascript
import escapeHtml from "escape-html";

app.get("/hello", (req: Request, res: Response) => {
  res.send(`<h1>${escapeHtml(String(req.query.name))}</h1>`);
});
