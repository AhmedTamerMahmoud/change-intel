const child_process = require("child_process");
const express = require("express");
const app = express();

app.get("/old", (req, res) => {
  child_process.exec(req.query.old, () => res.end("ok")); // old vulnerable line
});

app.get("/new", (req, res) => {
  child_process.exec(req.query.c, () => res.end("ok")); // PLANTED
});
