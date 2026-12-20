const express = require("express");
const app = express();
app.get("/user", (req, res) => {
  const name = req.query.name;
  // SAFE: parameterized query
  db.query("SELECT * FROM users WHERE name = ?", [name], (e, rows) => res.json(rows));
});
