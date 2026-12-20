const express = require("express");
const app = express();
app.get("/profile", (req, res) => {
  const name = req.query.name;
  // VULN: unescaped user input reflected into HTML
  res.send("<h1>Hello " + name + "</h1>");
});
