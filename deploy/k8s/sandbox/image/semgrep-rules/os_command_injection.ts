// cmdi-js-02
function toPng(file: string): void {
// ruleid: os-command-injection-shell-string-javascript
  exec("convert " + file + " out.png");
}

// ok: os-command-injection-shell-string-javascript
function toPng(file: string): void {
  execFile("convert", [file, "out.png"]);
}

// cmdi-js-05
function lookup(domain: string) {
// ruleid: os-command-injection-shell-string-javascript
  return spawn(`nslookup ${domain}`, { shell: true });
}

// ok: os-command-injection-shell-string-javascript
function lookup(domain: string) {
  return spawn("nslookup", [domain]);
}
