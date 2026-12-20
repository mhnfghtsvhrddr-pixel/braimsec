import express, { Request, Response } from "express";
import escapeHtml from "escape-html";
const app = express();
app.get("/profile", (req: Request, res: Response) => {
  const name = String(req.query.name || "");
  // SAFE: output is escaped
  res.send(`<h1>Hello ${escapeHtml(name)}</h1>`);
});
