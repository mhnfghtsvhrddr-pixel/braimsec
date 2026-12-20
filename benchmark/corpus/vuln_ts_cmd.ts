import { exec } from "child_process";
import express, { Request, Response } from "express";
const app = express();
app.get("/ping", (req: Request, res: Response) => {
  const host = String(req.query.host || "");
  // VULN: user input interpolated into shell command
  exec(`ping -c 1 ${host}`, (e, out) => res.send(out));
});
