import express, { Request, Response } from "express";
import * as fs from "fs";
import * as path from "path";
const app = express();
app.get("/download", (req: Request, res: Response) => {
  const name = req.query.name as string;
  // VULN: user-controlled filename joined without containment check;
  // "../../etc/passwd" escapes the files directory.
  const file = path.join("/var/www/files", name);
  res.send(fs.readFileSync(file, "utf8"));
});
