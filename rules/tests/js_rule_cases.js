function badDom(el, html) {
  // ruleid: tirscr.js.xss.dom
  el.innerHTML = html;
}

function goodDom(el, text) {
  // ok: tirscr.js.xss.dom
  el.textContent = text;
}

function badEval(expr) {
  // ruleid: tirscr.js.code-injection.eval
  return eval(expr);
}

function goodJson(raw) {
  // ok: tirscr.js.code-injection.eval
  return JSON.parse(raw);
}