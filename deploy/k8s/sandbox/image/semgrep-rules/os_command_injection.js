// cmdi-js-01
function ping(host, cb) {
// ruleid: os-command-injection-shell-string-javascript
  exec(`ping -c 1 ${host}`, cb);
}

// ok: os-command-injection-shell-string-javascript
function ping(host, cb) {
  execFile("ping", ["-c", "1", host], cb);
}

// cmdi-js-03
function logsByAuthor(author) {
// ruleid: os-command-injection-shell-string-javascript
  return execSync(`git log --author=${author}`);
}

// ok: os-command-injection-shell-string-javascript
function logsByAuthor(author) {
  return execFileSync("git", ["log", `--author=${author}`]);
}

// cmdi-js-04
function zipDir(name, dir, cb) {
// ruleid: os-command-injection-shell-string-javascript
  exec(`zip -r ${name}.zip ${dir}`, { shell: "/bin/bash" }, cb);
}

// ok: os-command-injection-shell-string-javascript
function zipDir(name, dir, cb) {
  execFile("zip", ["-r", `${name}.zip`, dir], cb);
}
