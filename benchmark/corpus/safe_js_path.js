const fs = require("fs");
const path = require("path");
const express = require("express");
const app = express();
app.get("/file", (req, res) => {
  const name = path.basename(req.query.file || "");
  // SAFE: confined to /data via basename
  res.send(fs.readFileSync(path.join("/data", name), "utf8"));
});
