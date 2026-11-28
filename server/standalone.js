// Local server: API + built static site (run `npm run build` first for the UI).
import express from "express";
import { fileURLToPath } from "node:url";
import app from "./app.js";

const pub = fileURLToPath(new URL("../public", import.meta.url));
app.use(express.static(pub, { extensions: ["html"], dotfiles: "allow" }));
app.get(/^\/dashboard(\/.*)?$/, (_req, res) => res.sendFile(`${pub}/dashboard/index.html`, { dotfiles: "allow" }));

const port = Number(process.env.PORT || 8787);
app.listen(port, "127.0.0.1", () => console.log(`complyd listening on http://127.0.0.1:${port}`));
