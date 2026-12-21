const express = require("express");
const app = express();
app.use(express.json());
const BLOCKED = new Set(["__proto__", "constructor", "prototype"]);
function merge(target, source) {
  for (const key of Object.keys(source)) {
    // SAFE: prototype-polluting keys are rejected before assignment.
    if (BLOCKED.has(key)) continue;
    target[key] = source[key];
  }
  return target;
}
app.post("/settings", (req, res) => {
  res.json(merge({}, req.body));
});
