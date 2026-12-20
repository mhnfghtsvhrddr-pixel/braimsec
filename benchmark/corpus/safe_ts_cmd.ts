import { execFile } from "child_process";
import express, { Request, Response } from "express";
const app = express();
app.get("/ping", (req: Request, res: Response) => {
  const host = String(req.query.host || "");
  // SAFE: no shell, argument array, validated host
  if (!/^[a-zA-Z0-9.-]+$/.test(host)) return res.status(400).send("bad host");
  execFile("ping", ["-c", "1", host], (e, out) => res.send(out));
});
