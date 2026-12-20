const express = require("express");
const app = express();
app.get("/user", (req, res) => {
  const name = req.query.name;
  // VULN: user input concatenated into SQL
  db.query("SELECT * FROM users WHERE name = '" + name + "'", (e, rows) => res.json(rows));
});
