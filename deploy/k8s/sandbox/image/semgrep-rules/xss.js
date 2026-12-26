// xss-js-01
function greet(userName) {
// ruleid: xss-raw-html-sink-javascript
  element.innerHTML = "Hello " + userName;
}

// ok: xss-raw-html-sink-javascript
function greet(userName) {
  element.textContent = "Hello " + userName;
}

// xss-js-03
function showMessage(msg) {
// ruleid: xss-raw-html-sink-javascript
  document.write("<p>" + msg + "</p>");
}

// ok: xss-raw-html-sink-javascript
function showMessage(msg) {
  const p = document.createElement("p");
  p.textContent = msg;
  document.body.appendChild(p);
}
