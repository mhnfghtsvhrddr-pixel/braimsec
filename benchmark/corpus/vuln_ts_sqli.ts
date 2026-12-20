import express, { Request, Response } from "express";
const app = express();
app.get("/user", (req: Request, res: Response) => {
  const name = String(req.query.name || "");
  // VULN: user input interpolated into SQL
  db.query(`SELECT * FROM users WHERE name = '${name}'`, (e: unknown, rows: unknown) => res.json(rows));
});
