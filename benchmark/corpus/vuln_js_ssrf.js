const express = require("express");
const app = express();
app.get("/fetch", async (req, res) => {
  const url = req.query.url;
  // VULN: server-side request to user-controlled URL
  const r = await fetch(url);
  res.send(await r.text());
});
