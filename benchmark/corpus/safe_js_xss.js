const express = require("express");
const escapeHtml = require("escape-html");
const app = express();
app.get("/profile", (req, res) => {
  const name = req.query.name;
  // SAFE: output is escaped
  res.send("<h1>Hello " + escapeHtml(name) + "</h1>");
});
