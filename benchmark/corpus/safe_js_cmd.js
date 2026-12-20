const { execFile } = require("child_process");
const express = require("express");
const app = express();
app.get("/ping", (req, res) => {
  const host = req.query.host;
  // SAFE: no shell, argument array
  if (!/^[a-zA-Z0-9.-]+$/.test(host)) return res.status(400).send("bad host");
  execFile("ping", ["-c", "1", host], (e, out) => res.send(out));
});
