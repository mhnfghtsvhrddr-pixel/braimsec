const express = require("express");
const app = express();
const ALLOWED = new Set(["https://api.example.com/"]);
app.get("/fetch", async (req, res) => {
  const url = req.query.url;
  // SAFE: allowlist before requesting
  if (!ALLOWED.has(url)) return res.status(400).send("blocked");
  const r = await fetch(url);
  res.send(await r.text());
});
