import express, { Request, Response } from "express";
import * as fs from "fs";
import * as path from "path";
const app = express();
const BASE = "/var/www/files";
app.get("/download", (req: Request, res: Response) => {
  const name = req.query.name as string;
  const file = path.resolve(BASE, name);
  // SAFE: resolved path must stay inside BASE, else rejected.
  if (!file.startsWith(BASE + path.sep)) {
    res.status(400).send("bad path");
    return;
  }
  res.send(fs.readFileSync(file, "utf8"));
});
