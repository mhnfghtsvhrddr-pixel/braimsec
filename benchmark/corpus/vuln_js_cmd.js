const { exec } = require("child_process");
const express = require("express");
const app = express();
app.get("/ping", (req, res) => {
  const host = req.query.host;
  // VULN: user input concatenated into shell command
  exec("ping -c 1 " + host, (e, out) => res.send(out));
});
