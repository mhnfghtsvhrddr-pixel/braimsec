const express = require("express");
const app = express();
app.use(express.json());
function merge(target, source) {
  for (const key of Object.keys(source)) {
    // VULN: user-controlled key assigned without blocking __proto__,
    // so {"__proto__": {...}} pollutes Object.prototype.
    target[key] = source[key];
  }
  return target;
}
app.post("/settings", (req, res) => {
  res.json(merge({}, req.body));
});
