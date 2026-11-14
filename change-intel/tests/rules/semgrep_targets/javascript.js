const express = require('express')
const { exec, execFile } = require('child_process')
const fs = require('fs')
const path = require('path')
const axios = require('axios')
const _ = require('lodash')
const app = express()

app.get('/user', async (req, res) => {
  const id = req.query.id
  // ruleid: sg-js-sqli
  const rows = await db.query(`SELECT * FROM users WHERE id = ${id}`)
  // ruleid: sg-js-sqli
  await db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'")
  // ok: sg-js-sqli
  await db.query('SELECT * FROM users WHERE id = $1', [id])
  // ok: sg-js-sqli
  await db.query(`SELECT * FROM users WHERE id = ${parseInt(id)}`)
  res.json(rows)
})

app.post('/ping', (req, res) => {
  // ruleid: sg-js-command-injection
  exec(`ping -c 1 ${req.body.host}`, (e, out) => res.json({ out }))
  // ok: sg-js-command-injection
  execFile('ping', ['-c', '1', req.body.host], () => {})
})

app.post('/calc', (req, res) => {
  // ruleid: sg-js-code-injection
  const v = eval(req.body.expr)
  res.json({ v })
})

app.get('/proxy', async (req, res) => {
  // ruleid: sg-js-ssrf
  const r = await axios.get(req.query.url)
  // ok: sg-js-ssrf
  const r2 = await axios.get(`https://api.example.com/items/${req.query.id}`)
  res.json([r.data, r2.data])
})

app.get('/file', (req, res) => {
  // ruleid: sg-js-path-traversal
  res.sendFile(path.join(__dirname, 'uploads', req.query.name))
  // ruleid: sg-js-path-traversal
  fs.readFile('./files/' + req.params.f, () => {})
  // ok: sg-js-path-traversal
  res.sendFile(path.join(__dirname, 'uploads', path.basename(req.query.name)))
})

app.get('/go', (req, res) => {
  // ruleid: sg-js-open-redirect
  res.redirect(req.query.next)
  // ok: sg-js-open-redirect
  res.redirect('/home')
})

app.get('/hello', (req, res) => {
  // ruleid: sg-js-reflected-xss
  res.send('<h1>Hello ' + req.query.name + '</h1>')
  // ok: sg-js-reflected-xss
  res.send('<h1>Hello ' + escapeHtml(req.query.name) + '</h1>')
})

app.post('/login', async (req, res) => {
  // ruleid: sg-js-nosql-injection
  const user = await User.findOne({ email: req.body.email, password: req.body.password })
  // ok: sg-js-nosql-injection
  const u2 = await User.findOne({ email: String(req.body.email) })
  res.json({ user, u2 })
})

app.post('/settings', (req, res) => {
  // ruleid: sg-js-prototype-pollution
  _.merge(config, req.body)
  // ok: sg-js-prototype-pollution
  _.merge(config, { theme: 'dark' })
  res.end()
})

app.get('/re', (req, res) => {
  // ok: sg-js-command-injection
  const m = /^(\d+)$/.exec(req.query.n)
  const cp = require('child_process')
  // ruleid: sg-js-command-injection
  cp.execSync('convert ' + req.query.file + ' out.png')
  res.json(m)
})
