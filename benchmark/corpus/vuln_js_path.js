const fs = require("fs");
const express = require("express");
const app = express();
app.get("/file", (req, res) => {
  const name = req.query.file;
  // VULN: user input used directly as filesystem path
  res.send(fs.readFileSync("/data/" + name, "utf8"));
});
