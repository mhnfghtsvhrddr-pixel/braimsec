import express, { Request, Response } from "express";
const app = express();
app.get("/profile", (req: Request, res: Response) => {
  const name = String(req.query.name || "");
  // VULN: unescaped user input reflected into HTML
  res.send(`<h1>Hello ${name}</h1>`);
});
