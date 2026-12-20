const express = require("express");
const app = express();
app.get("/calc", (req, res) => {
  const n = Number(req.query.n);
  // SAFE: numeric parsing, no eval
  if (!Number.isFinite(n)) return res.status(400).send("bad number");
  res.send(String(n * 2));
});
