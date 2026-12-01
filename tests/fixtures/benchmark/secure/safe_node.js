const { execFile } = require("child_process");

function renderProfile(el, bio) {
  el.textContent = bio;
}

function parseInput(raw) {
  return JSON.parse(raw);
}

function listDir(res) {
  res.setHeader("Access-Control-Allow-Origin", "[https://portal.staarken.local](https://portal.staarken.local)");
  execFile("ls", ["-la"], { shell: false }, () => {});
}