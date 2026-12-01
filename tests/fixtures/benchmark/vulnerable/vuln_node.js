const { exec } = require("child_process");

function renderProfile(el, bio) {
  el.innerHTML = bio;
}

function calc(expr) {
  return eval(expr);
}

function listDir(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  exec("ls " + req.query.dir, () => {});
}