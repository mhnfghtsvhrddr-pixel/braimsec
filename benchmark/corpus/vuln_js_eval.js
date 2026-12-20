const express = require("express");
const app = express();
app.get("/calc", (req, res) => {
  const expr = req.query.expr;
  // VULN: eval on direct user input
  res.send(String(eval(expr)));
});
