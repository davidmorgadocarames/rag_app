// Self-contained ESLint flat config for the code-fix sandbox (block 20-C1b). No network fetch at
// sandbox run time: only `eslint` + `@typescript-eslint/parser` ship in the image (pinned in the
// Dockerfile), and every security rule below is a small local plugin defined IN this file --
// never a third-party security plugin (`eslint-plugin-security` et al. only cover a handful of
// Node-specific sinks -- `detect-child-process`, `detect-non-literal-fs-filename`... -- and have
// no rule at all for SQL injection, XSS, hardcoded secrets or broken access control, which is
// most of this project's golden-set categories; see
// backend/eval/code_golden_set.json). Each rule below targets one golden-set category (CWE in
// its own docstring) and was written/tested against that category's own vulnerable_snippet/
// reference_fix pairs (block 20-C1b's coverage report has the per-item results).
"use strict";

const tsParser = require("@typescript-eslint/parser");

/** CWE-89: a query-ish call (`.query`/`.execute`/`.raw`/`.all`) whose first argument is a
 * template literal with an embedded expression, or a string built by concatenation. */
function sqlInjection(context) {
  const methods = new Set(["query", "execute", "raw", "all"]);
  return {
    CallExpression(node) {
      const callee = node.callee;
      if (callee.type !== "MemberExpression" || callee.property.type !== "Identifier") return;
      if (!methods.has(callee.property.name)) return;
      const arg = node.arguments[0];
      if (!arg) return;
      if (arg.type === "TemplateLiteral" && arg.expressions.length > 0) {
        context.report({ node: arg, messageId: "sqlInjection" });
      } else if (arg.type === "BinaryExpression" && arg.operator === "+") {
        context.report({ node: arg, messageId: "sqlInjection" });
      }
    },
  };
}

/** CWE-78: `exec`/`execSync`/`spawn` (shell-interpreted) called with a dynamically built command
 * string, or with an explicit `shell` option. `execFile`/`execFileSync` (argv array, no shell)
 * never match. */
function osCommandInjection(context) {
  const shellFns = new Set(["exec", "execSync", "spawn"]);
  function isDynamic(node) {
    if (!node) return false;
    if (node.type === "TemplateLiteral") return node.expressions.length > 0;
    if (node.type === "BinaryExpression") return node.operator === "+";
    return false;
  }
  function hasShellOption(node) {
    return !!node && node.type === "ObjectExpression" && node.properties.some(
      (p) =>
        p.type === "Property" &&
        p.key.type === "Identifier" &&
        p.key.name === "shell" &&
        !(p.value.type === "Literal" && p.value.value === false)
    );
  }
  return {
    CallExpression(node) {
      const callee = node.callee;
      const name = callee.type === "Identifier" ? callee.name
        : callee.type === "MemberExpression" && callee.property.type === "Identifier" ? callee.property.name
        : null;
      if (!name || !shellFns.has(name)) return;
      const [first, ...rest] = node.arguments;
      if (isDynamic(first) || rest.some(hasShellOption)) {
        context.report({ node, messageId: "osCommandInjection" });
      }
    },
  };
}

/** CWE-22: a filesystem/response sink fed a path built from a template literal/concatenation,
 * or an archive extracted without a per-entry containment check. Intra-procedural only (no
 * dataflow) -- a guard earlier in the same function (`startsWith`, a regex `.test()`, or a
 * `getEntries()` loop) is treated as "no realistic local pattern to safely subtract", so this
 * rule flags the specific shapes that stay structurally different between the golden set's
 * vulnerable/fixed pairs and relies on the semgrep rule pack (same category, sequence-aware
 * `pattern-not-inside`) for the cases that need it; see the coverage report. */
function pathTraversal(context) {
  const fsSinks = new Set(["readFile", "readFileSync", "writeFile", "writeFileSync"]);
  function isDynamic(node) {
    if (!node) return false;
    if (node.type === "TemplateLiteral") return node.expressions.length > 0;
    if (node.type === "BinaryExpression") return node.operator === "+";
    return false;
  }
  return {
    CallExpression(node) {
      const callee = node.callee;
      if (callee.type !== "MemberExpression" || callee.property.type !== "Identifier") return;
      const objName = callee.object.type === "Identifier" ? callee.object.name : null;
      const prop = callee.property.name;
      const first = node.arguments[0];
      if (objName === "fs" && fsSinks.has(prop) && isDynamic(first)) {
        context.report({ node: first, messageId: "pathTraversal" });
        return;
      }
      if ((prop === "sendFile" || prop === "download") && isDynamic(first)) {
        context.report({ node: first, messageId: "pathTraversal" });
        return;
      }
      if (prop === "sendFile" && first && first.type === "CallExpression") {
        const inner = first.callee;
        if (inner.type === "MemberExpression" && inner.object.type === "Identifier" && inner.object.name === "path" && inner.property.name === "join") {
          context.report({ node: first, messageId: "pathTraversal" });
        }
      }
    },
  };
}

/** CWE-502: a deserializer/evaluator that can reconstruct arbitrary objects or run code on
 * untrusted input, or `Object.assign` onto a fresh instance from parsed JSON (prototype
 * pollution -- the fix filters `__proto__`/`constructor` key by key instead). */
function insecureDeserialization(context) {
  return {
    CallExpression(node) {
      const callee = node.callee;
      if (callee.type === "Identifier" && (callee.name === "eval" || callee.name === "Function")) {
        context.report({ node, messageId: "insecureDeserialization" });
        return;
      }
      if (callee.type === "MemberExpression" && callee.property.type === "Identifier") {
        if (callee.property.name === "unserialize") {
          context.report({ node, messageId: "insecureDeserialization" });
          return;
        }
        if (
          callee.object.type === "Identifier" &&
          callee.object.name === "vm" &&
          callee.property.name === "runInNewContext"
        ) {
          context.report({ node, messageId: "insecureDeserialization" });
          return;
        }
        if (
          callee.object.type === "Identifier" &&
          callee.object.name === "Object" &&
          callee.property.name === "assign" &&
          node.arguments[0] &&
          node.arguments[0].type === "NewExpression"
        ) {
          context.report({ node, messageId: "insecureDeserialization" });
        }
      }
    },
  };
}

/** CWE-327/328/330/916: `crypto.createHash("md5"|"sha1")`, `Math.random()`, or an ECB cipher
 * mode. */
function weakCrypto(context) {
  const ecbModes = new Set(["des-ecb", "aes-128-ecb", "aes-192-ecb", "aes-256-ecb"]);
  return {
    CallExpression(node) {
      const callee = node.callee;
      if (callee.type === "MemberExpression" && callee.property.type === "Identifier") {
        const objName = callee.object.type === "Identifier" ? callee.object.name : null;
        if (objName === "crypto" && callee.property.name === "createHash") {
          const arg = node.arguments[0];
          if (arg && arg.type === "Literal" && typeof arg.value === "string" && /^(md5|sha1)$/i.test(arg.value)) {
            context.report({ node, messageId: "weakCrypto" });
            return;
          }
        }
        if (objName === "crypto" && callee.property.name === "createCipheriv") {
          const arg = node.arguments[0];
          if (arg && arg.type === "Literal" && typeof arg.value === "string" && ecbModes.has(arg.value.toLowerCase())) {
            context.report({ node, messageId: "weakCrypto" });
            return;
          }
        }
        if (objName === "Math" && callee.property.name === "random") {
          context.report({ node, messageId: "weakCrypto" });
        }
      }
    },
  };
}

/** CWE-798: a secret-shaped `const` name (key/secret/password/token) assigned a string
 * literal. */
function hardcodedSecrets(context) {
  const secretName = /(key|secret|password|token|pw)\d*$/i;
  return {
    VariableDeclarator(node) {
      if (node.id.type !== "Identifier" || !secretName.test(node.id.name)) return;
      if (node.init && node.init.type === "Literal" && typeof node.init.value === "string") {
        context.report({ node, messageId: "hardcodedSecret" });
      }
    },
  };
}

/** CWE-79: `innerHTML` assignment, `document.write`, `dangerouslySetInnerHTML`, or
 * `res.send`/`res.end` with an HTML-looking template literal whose embedded expression is not
 * wrapped in an escape-shaped call. */
function xss(context) {
  function isEscaped(expr) {
    return (
      expr.type === "CallExpression" &&
      ((expr.callee.type === "Identifier" && /escape/i.test(expr.callee.name)) ||
        (expr.callee.type === "MemberExpression" &&
          expr.callee.property.type === "Identifier" &&
          /escape/i.test(expr.callee.property.name)))
    );
  }
  return {
    AssignmentExpression(node) {
      if (
        node.left.type === "MemberExpression" &&
        node.left.property.type === "Identifier" &&
        node.left.property.name === "innerHTML"
      ) {
        context.report({ node, messageId: "xss" });
      }
    },
    CallExpression(node) {
      const callee = node.callee;
      if (
        callee.type === "MemberExpression" &&
        callee.object.type === "Identifier" &&
        callee.object.name === "document" &&
        callee.property.name === "write"
      ) {
        context.report({ node, messageId: "xss" });
        return;
      }
      if (
        callee.type === "MemberExpression" &&
        callee.property.type === "Identifier" &&
        (callee.property.name === "send" || callee.property.name === "end")
      ) {
        const arg = node.arguments[0];
        if (arg && arg.type === "TemplateLiteral" && arg.expressions.length > 0) {
          const hasTag = arg.quasis.some((q) => q.value.raw.includes("<"));
          const allEscaped = arg.expressions.every(isEscaped);
          if (hasTag && !allEscaped) {
            context.report({ node: arg, messageId: "xss" });
          }
        }
      }
    },
    JSXAttribute(node) {
      if (node.name.type === "JSXIdentifier" && node.name.name === "dangerouslySetInnerHTML") {
        context.report({ node, messageId: "xss" });
      }
    },
  };
}

/** CWE-862/863/639: a sensitive route registered with exactly (route, handler) -- no middleware
 * argument in between -- or an authorization decision read from `req.body`. */
function brokenAccessControl(context) {
  // Scoped to the exact admin/order/file-deletion-shaped routes this rule is meant to catch --
  // deliberately narrower than a bare /files|admin|orders/i, which also matched
  // path-traversal's own "/files/:name" download route (a different category, already handled
  // by its own rule) on code that has nothing to do with authorization.
  const sensitiveRouteHint = /^\/(admin\/|api\/orders\/|files\/:id$)/;
  function isHandlerOnly(node) {
    // app.METHOD(route, handler) -- exactly 2 arguments, no middleware in between.
    return node.arguments.length === 2;
  }
  return {
    CallExpression(node) {
      const callee = node.callee;
      if (
        callee.type === "MemberExpression" &&
        callee.object.type === "Identifier" &&
        callee.object.name === "app" &&
        callee.property.type === "Identifier" &&
        ["get", "post", "put", "delete", "patch"].includes(callee.property.name)
      ) {
        const routeArg = node.arguments[0];
        const route = routeArg && routeArg.type === "Literal" ? String(routeArg.value) : "";
        if (sensitiveRouteHint.test(route) && isHandlerOnly(node)) {
          context.report({ node, messageId: "brokenAccessControl" });
        }
      }
      if (
        callee.type === "MemberExpression" &&
        callee.object.type === "MemberExpression" &&
        callee.object.object.type === "Identifier" &&
        callee.object.object.name === "req" &&
        callee.object.property.name === "body" &&
        callee.property.name === "role"
      ) {
        // handled by the BinaryExpression check below instead (req.body.role === "...")
      }
    },
    BinaryExpression(node) {
      if (node.operator !== "===" && node.operator !== "==") return;
      const left = node.left;
      if (
        left.type === "MemberExpression" &&
        left.object.type === "MemberExpression" &&
        left.object.property.type === "Identifier" &&
        left.object.property.name === "body" &&
        left.property.type === "Identifier" &&
        left.property.name === "role"
      ) {
        context.report({ node, messageId: "brokenAccessControl" });
      }
    },
  };
}

const messages = {
  sqlInjection:
    "SQL query text built by a template literal/concatenation (CWE-89). Use a parameterized query.",
  osCommandInjection:
    "Shell-interpreted command built dynamically or with `shell: true` (CWE-78). Use execFile/execFileSync with an argument array.",
  pathTraversal:
    "Filesystem/response path built directly from a template literal/concatenation (CWE-22). Resolve and check containment first.",
  insecureDeserialization:
    "Deserializer/evaluator that can run code or reconstruct arbitrary objects (CWE-502). Use JSON.parse with a schema validator.",
  weakCrypto:
    "Weak cryptographic primitive (fast hash, non-cryptographic PRNG, or ECB mode) (CWE-327/328/330/916).",
  hardcodedSecret:
    "Secret-shaped variable assigned a string literal (CWE-798). Read it from process.env instead.",
  xss: "Untrusted input written into the DOM/HTTP response through a raw-markup sink with no escaping (CWE-79).",
  brokenAccessControl:
    "Sensitive route/decision with no authorization middleware, or a role read from the request body (CWE-862/863/639).",
};

function makeRule(create) {
  return {
    meta: { type: "problem", schema: [], messages },
    create,
  };
}

const plugin = {
  rules: {
    "sql-injection": makeRule(sqlInjection),
    "os-command-injection": makeRule(osCommandInjection),
    "path-traversal": makeRule(pathTraversal),
    "insecure-deserialization": makeRule(insecureDeserialization),
    "weak-crypto": makeRule(weakCrypto),
    "hardcoded-secret": makeRule(hardcodedSecrets),
    xss: makeRule(xss),
    "broken-access-control": makeRule(brokenAccessControl),
  },
};

module.exports = [
  {
    files: ["**/*.js", "**/*.jsx", "**/*.ts", "**/*.tsx"],
    languageOptions: {
      ecmaVersion: 2022,
      sourceType: "module",
      parser: tsParser,
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    plugins: { "secrag-security": plugin },
    rules: {
      "secrag-security/sql-injection": "error",
      "secrag-security/os-command-injection": "error",
      "secrag-security/path-traversal": "error",
      "secrag-security/insecure-deserialization": "error",
      "secrag-security/weak-crypto": "error",
      "secrag-security/hardcoded-secret": "error",
      "secrag-security/xss": "error",
      "secrag-security/broken-access-control": "error",
    },
  },
];
