"""Semgrep: dangerous code must be found and safe code must stay quiet.

Each case is a file with one line that ends with "// sink". BAD holds code in which data from outside
reaches a dangerous call: its rule must report that line. GOOD holds code that looks similar and is
safe: no rule may report anything in it. Add a pair of cases, one of each, with every rule change: a
rule that only becomes quieter may have become blind.

The live test runs the real Semgrep and is skipped unless LEAS_TEST_SEMGREP names its interpreter.
"""

from __future__ import annotations

import secrets
import shutil
from collections import Counter
from pathlib import Path

import pytest
from scanner_support import live_tool, register, requirement

from leas.discovery import collect
from leas.models import Method, Observation, ToolId
from leas.scanners import semgrep as semgrep_adapter
from leas.scanners.execute import scan

EV, EX, RE, DO, SQ, MO, TL, HO, RA = (
    "leas-js-code-injection-eval", "leas-node-command-injection-exec", "leas-react-dangerously-set-inner-html",
    "leas-dom-html-injection", "leas-sql-injection-query-string", "leas-mongodb-operator-injection",
    "leas-tls-verification-disabled", "leas-cookie-httponly-disabled", "leas-insecure-random-token",
)
ST = "leas-html-from-react-state"
TO = "leas-tls-verification-disabled-outside-production"
PT, SF, OR = "leas-node-path-traversal", "leas-node-ssrf", "leas-open-redirect"
CP = "import { exec, execSync } from 'child_process';\nimport path from 'path';\nimport fs from 'fs';\n"
PG = "import { Pool } from 'pg';\nconst pool = new Pool();\n"
ADS = "const { GoogleAdsApi } = require('google-ads-api');\nconst client = new GoogleAdsApi({});\nconst customer = client.Customer({});\n"

# Dangerous: every one must be reported at its sink line.
BAD = [
    (EX, "param.ts", CP + "export function log(branch: string) {\n  return execSync(`git log ${branch}`); // sink\n}\n"),
    (EX, "arrow-param.ts", CP + "export const log = (branch: string) => execSync('git log ' + branch); // sink\n"),
    (EX, "destructured-param.ts", CP + "export function log({ branch }: { branch: string }) {\n  execSync(`git log ${branch}`); // sink\n}\n"),
    (EX, "method-param.ts", CP + "export class Git {\n  log(branch: string) {\n    return execSync(`git log ${branch}`); // sink\n  }\n}\n"),
    (EX, "express-query.js", "const { exec } = require('child_process');\nmodule.exports = (req, res) => {\n  exec(`ping ${req.query.host}`, (e, out) => res.send(out)); // sink\n};\n"),
    (EX, "next-body.ts", CP + "export async function POST(request: Request) {\n  const { name } = await request.json();\n  execSync(`convert ${name}.png out.png`); // sink\n  return new Response('ok');\n}\n"),
    (EX, "via-variable.ts", CP + "export function run(name: string) {\n  const target = name.trim();\n  const command = 'ls ' + target;\n  execSync(command); // sink\n}\n"),
    (EX, "array-join.ts", CP + "export function run(files: string[]) {\n  execSync(['eslint', ...files].join(' ')); // sink\n}\n"),
    (EX, "loop-over-param.ts", CP + "export function run(files: string[]) {\n  for (const file of files) {\n    execSync(`rm ${file}`); // sink\n  }\n}\n"),
    (EX, "path-join-param.ts", CP + "export function run(name: string) {\n  execSync(`node ${path.join('/srv', name)}`); // sink\n}\n"),
    (EX, "fetched.ts", CP + "export async function run() {\n  const data = await (await fetch('https://example.org/x')).json();\n  execSync(`git checkout ${data.branch}`); // sink\n}\n"),
    (EX, "file-content.ts", CP + "export function run() {\n  const name = fs.readFileSync('/tmp/name', 'utf8');\n  execSync(`rm ${name}`); // sink\n}\n"),
    (EX, "parsed-json.ts", CP + "export function run() {\n  const data = JSON.parse(fs.readFileSync('/tmp/a.json', 'utf8'));\n  execSync(`rm ${data.file}`); // sink\n}\n"),
    (EX, "number-and-text.ts", CP + "export function run(n: string, name: string) {\n  execSync(`tail -${Number(n)} ${name}`); // sink\n}\n"),
    (EX, "searchparams.ts", CP + "export async function GET(request: Request) {\n  const { searchParams } = new URL(request.url);\n  execSync(`whois ${searchParams.get('d')}`); // sink\n  return new Response('');\n}\n"),
    (EX, "number-param-and-text.ts", CP + "export function run(limit: number, name: string) {\n  execSync(`tail -${limit} ${name}`); // sink\n}\n"),
    (EX, "body-in-number-variable.ts", CP + "export async function POST(request: Request) {\n  const body = await request.json();\n  const n: number = body.n;\n  execSync(`tail -${n} app.log`); // sink\n  return new Response('');\n}\n"),
    (SQ, "param.ts", PG + "export function find(name: string) {\n  return pool.query(`SELECT * FROM users WHERE name = '${name}'`); // sink\n}\n"),
    (SQ, "concat.ts", PG + "export const find = (id: string) => pool.query('SELECT * FROM users WHERE id = ' + id); // sink\n"),
    (SQ, "variable.ts", PG + "export function remove(id: string) {\n  const statement = 'DELETE FROM s WHERE id = ' + id;\n  return pool.query(statement); // sink\n}\n"),
    (SQ, "append.ts", PG + "export function list(req: any) {\n  let q = 'SELECT * FROM a';\n  if (req.query.sort) q += ' ORDER BY ' + req.query.sort;\n  return pool.query(q); // sink\n}\n"),
    (SQ, "text-object.ts", PG + "export const f = (n: string) => pool.query({ text: `UPDATE u SET a = 1 WHERE n = '${n}'` }); // sink\n"),
    (SQ, "prisma.ts", "import { PrismaClient } from '@prisma/client';\nconst prisma = new PrismaClient();\nexport const f = (e: string) => prisma.$queryRawUnsafe(`SELECT 1 FROM u WHERE e = '${e}'`); // sink\n"),
    (SQ, "express.js", "const { pool } = require('./db');\nmodule.exports = async (req, res) => {\n  res.json(await pool.query(`SELECT * FROM p WHERE id = ${req.params.id}`)); // sink\n};\n"),
    (SQ, "loop.ts", PG + "export async function f(names: string[]) {\n  for (const n of names) {\n    await pool.query(`DELETE FROM t WHERE n = '${n}'`); // sink\n  }\n}\n"),
    (SQ, "map-join.ts", PG + "export const f = (ids: string[]) => pool.query(`SELECT * FROM t WHERE id IN (${ids.map((i) => `'${i}'`).join(',')})`); // sink\n"),
    (SQ, "method.ts", PG + "export class Repo {\n  async byName(name: string) {\n    return pool.query(`SELECT 1 FROM t WHERE n='${name}'`); // sink\n  }\n}\n"),
    (SQ, "next-body.ts", PG + "export async function POST(request: Request) {\n  const body = await request.json();\n  await pool.query(`INSERT INTO t VALUES ('${body.a}')`); // sink\n  return new Response('');\n}\n"),
    (SQ, "customer-of-a-shop-database.ts", "import { customer } from './database';\nexport const f = (id: string) => customer.query(`SELECT * FROM c WHERE id = '${id}'`); // sink\n"),
    (MO, "payload-where-from-body.ts", "export async function POST(request: Request) {\n  const body = await request.json();\n  const docs = await payload.find({ collection: 'posts', where: body.where }); // sink\n  return Response.json(docs);\n}\n"),
    (MO, "payload-field-from-body.ts", "export async function POST(request: Request) {\n  const body = await request.json();\n  const docs = await payload.find({ collection: 'posts', where: { title: body.title } }); // sink\n  return Response.json(docs);\n}\n"),
    (MO, "payload-where-first.ts", "export async function POST(request: Request) {\n  const body = await request.json();\n  const docs = await payload.find({ where: body.where, collection: 'posts' }); // sink\n  return Response.json(docs);\n}\n"),
    (MO, "payload-spread-condition.ts", "export async function POST(request: Request) {\n  const body = await request.json();\n  const docs = await payload.find({ collection: 'posts', where: { title: { equals: 'a', ...body.more } } }); // sink\n  return Response.json(docs);\n}\n"),
    (MO, "mongo-field.js", "module.exports = async (req, res) => {\n  res.json(await users.findOne({ email: req.body.email })); // sink\n};\n"),
    (MO, "guard-of-another-field.js", "module.exports = async (req, res) => {\n  const { name, email } = req.body;\n  if (typeof name !== 'string') return res.status(400).end();\n  res.json(await users.findOne({ email })); // sink\n};\n"),
    (MO, "guard-with-and.js", "module.exports = async (req, res) => {\n  const { email } = req.body;\n  if (req.query.strict && typeof email !== 'string') return res.status(400).end();\n  res.json(await users.findOne({ email })); // sink\n};\n"),
    (MO, "guard-that-only-logs.js", "module.exports = async (req, res) => {\n  const { email } = req.body;\n  if (typeof email !== 'string') { console.warn('odd'); }\n  res.json(await users.findOne({ email })); // sink\n};\n"),
    (MO, "sql-library-whole-condition.js", "module.exports = async (req, res) => {\n  res.json(await Card.findOne({ where: req.body.where })); // sink\n};\n"),
    (MO, "sql-library-spread.js", "module.exports = async (req, res) => {\n  res.json(await Card.findOne({ where: { ...req.body, active: true } })); // sink\n};\n"),
    (TL, "agent.js", "const https = require('https');\nmodule.exports = new https.Agent({ rejectUnauthorized: false }); // sink\n"),
    (TL, "database.js", "const { Pool } = require('pg');\nmodule.exports = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } }); // sink\n"),
    (TL, "remote-host.ts", "import https from 'https';\nexport const r = https.request({ host: 'api.example.org', rejectUnauthorized: false }); // sink\n"),
    (TL, "production-branch.ts", "export const tls = process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : {}; // sink\n"),
    (TL, "env-switch.ts", "const insecure = process.env.TLS_INSECURE === 'true';\nexport const tls = insecure ? { rejectUnauthorized: false } : {}; // sink\n"),
    (TL, "else-of-development-branch.ts", "export function f(o: any) {\n  if (process.env.NODE_ENV !== 'production') {\n    o.tls = {};\n  } else {\n    o.tls = { rejectUnauthorized: false }; // sink\n  }\n}\n"),
    (TL, "or-development.ts", "export function f(o: any, x: boolean) {\n  if (x || process.env.NODE_ENV !== 'production') {\n    o.tls = { rejectUnauthorized: false }; // sink\n  }\n}\n"),
    (TO, "development-branch.ts", "export function f(o: any) {\n  if (process.env.NODE_ENV !== 'production') {\n    o.tls = { rejectUnauthorized: false }; // sink\n  }\n}\n"),
    (TO, "else-of-production-branch.ts", "export function f(o: any) {\n  if (process.env.NODE_ENV === 'production') {\n    o.tls = {};\n  } else {\n    o.rejectUnauthorized = false; // sink\n  }\n}\n"),
    (TO, "ternary.ts", "export const options = {\n  host: 'mail.example.org',\n  tls: process.env.NODE_ENV === 'production' ? undefined : { rejectUnauthorized: false }, // sink\n};\n"),
    (TO, "environment-variable.ts", "if (process.env.NODE_ENV === 'development') {\n  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // sink\n}\n"),
    # The condition kept in a variable first.
    (TO, "production-variable.ts", "const isProduction = process.env.NODE_ENV === \"production\";\nexport const ssl = isProduction ? { ca: 'x' } : { rejectUnauthorized: false }; // sink\n"),
    (TO, "production-variable-in-call.js", "const { Pool } = require('pg');\nlet isProduction = process.env.NODE_ENV == 'production';\nmodule.exports = new Pool({ ssl: isProduction ? { ca: process.env.CA } : { rejectUnauthorized: false } }); // sink\n"),
    (TO, "not-production-variable.ts", "var isProduction = process.env.NODE_ENV === 'production';\nexport function f(o: any) {\n  if (!isProduction) {\n    o.tls = { rejectUnauthorized: false }; // sink\n  }\n}\n"),
    (TO, "else-of-production-variable.js", "const isProduction = process.env.NODE_ENV === 'production';\nmodule.exports = (o) => {\n  if (isProduction) {\n    o.tls = {};\n  } else {\n    o.rejectUnauthorized = false; // sink\n  }\n};\n"),
    (TO, "development-variable.ts", "const isDev = process.env.NODE_ENV !== 'production';\nexport const ssl = isDev ? { rejectUnauthorized: false } : { ca: 'x' }; // sink\n"),
    (TO, "development-variable-if.js", "const isDevelopment = process.env.NODE_ENV === \"development\";\nif (isDevelopment) {\n  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // sink\n}\n"),
    (TO, "switch-variable-in-call.ts", "const insecure = process.env.TLS_INSECURE === 'true' && process.env.NODE_ENV !== 'production';\nexport const agent = new https.Agent(insecure ? { rejectUnauthorized: false } : {}); // sink\n"),
    (TL, "production-variable-branch.ts", "const isProduction = process.env.NODE_ENV === 'production';\nexport const ssl = isProduction ? { rejectUnauthorized: false } : { ca: 'x' }; // sink\n"),
    (TL, "if-production-variable.ts", "const isProduction = process.env.NODE_ENV === 'production';\nexport function f(o: any) {\n  if (isProduction) {\n    o.tls = { rejectUnauthorized: false }; // sink\n  }\n}\n"),
    (TL, "else-of-development-variable.ts", "const isDev = process.env.NODE_ENV !== 'production';\nexport const ssl = isDev ? { ca: 'x' } : { rejectUnauthorized: false }; // sink\n"),
    (TL, "variable-from-settings.ts", "const isProduction = config.production;\nexport const ssl = isProduction ? { ca: 'x' } : { rejectUnauthorized: false }; // sink\n"),
    (TL, "outside-the-variable-condition.ts", "const isProduction = process.env.NODE_ENV === 'production';\nexport const ssl = { rejectUnauthorized: false, ca: isProduction ? 'x' : undefined }; // sink\n"),
    (TL, "reassigned-variable.ts", "let isDev = process.env.NODE_ENV !== 'production';\nisDev = isDev || process.env.FORCE === '1';\nexport const ssl = isDev ? { rejectUnauthorized: false } : {}; // sink\n"),
    (HO, "session.ts", "export const f = (res: any, t: string) => res.cookie('session', t, { httpOnly: false, secure: true }); // sink\n"),
    (HO, "auth-token.ts", "import { cookies } from 'next/headers';\nexport async function f(t: string) {\n  (await cookies()).set('auth-token', t, { httpOnly: false }); // sink\n}\n"),
    (HO, "jwt-object.ts", "export function f(response: any, t: string) {\n  response.cookies.set({ name: 'jwt', value: t, httpOnly: false }); // sink\n}\n"),
    (HO, "constant-name.ts", "const SESSION_COOKIE = 'app_session';\nexport const f = (res: any, t: string) => res.cookie(SESSION_COOKIE, t, { httpOnly: false }); // sink\n"),
    (HO, "session-config.js", "const session = require('express-session');\nmodule.exports = session({ secret: process.env.S, cookie: { httpOnly: false } }); // sink\n"),
    (RA, "reset-token.js", "const resetToken = Math.random().toString(36).slice(2); // sink\nmodule.exports = resetToken;\n"),
    (RA, "session-id.js", "const sessionId = Math.floor(Math.random() * 1e9); // sink\nmodule.exports = sessionId;\n"),
    (RA, "generate-password.ts", "export const user = { password: Math.random().toString(36) }; // sink\n"),
    (RA, "api-key.ts", "export const apiKey = 'k_' + Math.random().toString(36); // sink\n"),
    (RA, "password-function.ts", "export function generatePassword() { // sink\n  const upper = 'ABC'[Math.floor(Math.random() * 3)];\n  const password = upper + Math.random().toString(36).slice(2);\n  const salt = Math.random().toString(36);\n  return password.split('').sort(() => Math.random() - 0.5).join('') + salt;\n}\n"),
    (RE, "prop.tsx", "export const P = ({ html }: { html: string }) => <div dangerouslySetInnerHTML={{ __html: html }} />; // sink\n"),
    (RE, "built.tsx", "export const P = ({ title }: { title: string }) => <div dangerouslySetInnerHTML={{ __html: `<b>${title}</b>` }} />; // sink\n"),
    (RE, "object-prop.tsx", "export const P = ({ content }: any) => <div dangerouslySetInnerHTML={content} />; // sink\n"),
    (RE, "json-in-script.tsx", "export const P = ({ data }: any) => <script dangerouslySetInnerHTML={{ __html: JSON.stringify(data) }} />; // sink\n"),
    (RE, "unsafe-name.tsx", "import { unsafeHtml } from './x';\nexport const P = ({ html }: any) => <div dangerouslySetInnerHTML={{ __html: unsafeHtml(html) }} />; // sink\n"),
    (RE, "fetched.tsx", "export default async function P() {\n  const post = await (await fetch('https://example.org/p')).json();\n  return <div dangerouslySetInnerHTML={{ __html: post.body }} />; // sink\n}\n"),
    (RE, "partly-escaped.tsx", "import { escapeHtml } from './x';\nexport const P = ({ a, b }: any) => <div dangerouslySetInnerHTML={{ __html: escapeHtml(a) + b }} />; // sink\n"),
    (DO, "param.js", "export function render(element, html) {\n  element.innerHTML = html; // sink\n}\n"),
    (DO, "fetched-message.js", "export async function f(el) {\n  const r = await fetch('/api/x');\n  const data = JSON.parse(await r.text());\n  el.innerHTML = `<p>${data.message || 'Done'}</p>`; // sink\n}\n"),
    (DO, "location.js", "document.getElementById('x').innerHTML = decodeURIComponent(location.hash.slice(1)); // sink\n"),
    (DO, "error-message.js", "export async function f(el) {\n  try { await fetch('/x'); } catch (error) {\n    el.innerHTML = `Error: ${error.message}`; // sink\n  }\n}\n"),
    (DO, "adjacent.js", "export function f(el, name) {\n  el.insertAdjacentHTML('beforeend', `<p>${name}</p>`); // sink\n}\n"),
    (DO, "same-name-earlier.tsx", "import { useEffect, useRef } from 'react';\ntype Session = { htmlSnippet: string };\nfunction Cancel({ orderId }: { orderId: string }) {\n  return <b>{orderId}</b>;\n}\nexport default function Page() {\n  const session = load() as Session;\n  const { htmlSnippet } = session;\n  return <Snippet htmlSnippet={htmlSnippet} />;\n}\nfunction Snippet({ htmlSnippet }: { htmlSnippet: string }) {\n  const ref = useRef<HTMLDivElement>(null);\n  useEffect(() => {\n    ref.current!.innerHTML = htmlSnippet; // sink\n  }, [htmlSnippet]);\n  return <div ref={ref} />;\n}\n"),
    (DO, "error-with-finally.js", "export async function f(el) {\n  try {\n    await fetch('/x');\n  } catch (error) {\n    el.innerHTML = `Error: ${error.message}`; // sink\n  } finally {\n    done();\n  }\n}\n"),
    (DO, "effect-closure.tsx", "import { useEffect, useRef } from 'react';\nfunction Snippet({ htmlSnippet }: { htmlSnippet: string }) {\n  const ref = useRef<HTMLDivElement>(null);\n  useEffect(() => {\n    const el = ref.current;\n    if (!el) return;\n    el.innerHTML = '';\n    if (!htmlSnippet) return;\n    el.innerHTML = htmlSnippet; // sink\n  }, [htmlSnippet]);\n  return <div ref={ref} />;\n}\nexport default Snippet;\n"),
    (DO, "effect-closure-any.jsx", "import { useEffect, useRef } from 'react';\nexport const Snippet = ({ html }) => {\n  const ref = useRef(null);\n  useEffect(() => {\n    ref.current.innerHTML = html; // sink\n  }, [html]);\n  return <div ref={ref} />;\n};\n"),
    (ST, "state-from-fetch.jsx", "import { useEffect, useRef, useState } from 'react';\nexport function S() {\n  const [html, setHtml] = useState('');\n  const ref = useRef(null);\n  useEffect(() => { fetch('/x').then((r) => r.text()).then(setHtml); }, []);\n  useEffect(() => {\n    ref.current.innerHTML = html; // sink\n  }, [html]);\n  return <div ref={ref} />;\n}\n"),
    (ST, "typed-state-in-large-component.tsx", "import { useRef, useState } from 'react';\nexport function W() {\n  const [snippet, setSnippet] = useState<string | null>(null);\n  const [busy, setBusy] = useState(false);\n  const ref = useRef<HTMLDivElement>(null);\n  function show() {\n    if (snippet && ref.current) {\n      ref.current.innerHTML = snippet; // sink\n    }\n  }\n  return <div ref={ref} onClick={show} aria-busy={busy} />;\n}\n"),
    (ST, "state-as-prop.tsx", "import { useState } from 'react';\nexport function W() {\n  const [body, setBody] = useState('');\n  return <div dangerouslySetInnerHTML={{ __html: body }} />; // sink\n}\n"),
    (SQ, "closure.ts", PG + "export function f(name: string) {\n  return withRetry(async () => {\n    return pool.query(`SELECT 1 FROM t WHERE n = '${name}'`); // sink\n  });\n}\n"),
    (EX, "closure.ts", CP + "export function f(name: string) {\n  return new Promise((resolve) => {\n    exec(`ls ${name}`, (e, out) => resolve(out)); // sink\n  });\n}\n"),
    (EX, "renamed-param.ts", CP + "export function log({ branch: b }: { branch: string }) {\n  execSync(`git log ${b}`); // sink\n}\n"),
    (EX, "default-param.ts", CP + "export function log({ branch = 'main' }: { branch?: string }) {\n  execSync(`git log ${branch}`); // sink\n}\n"),
    (EX, "two-destructured.ts", CP + "export const log = ({ a, branch }: { a: string; branch: string }) => {\n  execSync(`git log ${branch}`); // sink\n};\n"),
    (EX, "second-param.ts", CP + "export async function log(dir: string, { branch }: { branch: string }) {\n  execSync(`git log ${branch}`); // sink\n}\n"),
    (EX, "default-untyped.js", "const { execSync } = require('child_process');\nmodule.exports = ({ branch = 'main' }) => execSync(`git log ${branch}`); // sink\n"),
    (EX, "helper-with-one-outside-call.js", "const { execSync } = require('child_process');\nfunction run(command) {\n  return execSync(command);\n}\nmodule.exports = (req, res) => {\n  run('git status');\n  res.send(run('git log ' + req.query.branch)); // sink\n};\n"),
    (EX, "helper-only-exported.js", "const { execSync } = require('child_process');\nfunction run(command) {\n  return execSync(command); // sink\n}\nmodule.exports = { run };\n"),
    (EX, "default-second-param.ts", CP + "export const log = (dir: string, { branch = 'main' }: { branch?: string }) => execSync(`git log ${branch}`); // sink\n"),
    (RE, "default-value.tsx", "export function P({ html = '' }: { html?: string }) {\n  return <div dangerouslySetInnerHTML={{ __html: html }} />; // sink\n}\n"),
    (RE, "helper-that-does-not-clean.tsx", "function build(title: string) {\n  return '<b>' + title.trim() + '</b>';\n}\nexport const P = ({ title }: { title: string }) => <div dangerouslySetInnerHTML={{ __html: build(title) }} />; // sink\n"),
    (RE, "memo-without-cleaning.tsx", "import { useMemo } from 'react';\nexport function P({ title }: { title: string }) {\n  const html = useMemo(() => '<b>' + title + '</b>', [title]);\n  return <div dangerouslySetInnerHTML={{ __html: html }} />; // sink\n}\n"),
    (RE, "use-client-children.tsx", "export const P = (props: { body: string }) => <article dangerouslySetInnerHTML={{ __html: props.body }} />; // sink\n"),
    (SQ, "ads-table.ts", PG + "import { adsTable } from './ads';\nexport const f = (id: string) => pool.query(`SELECT * FROM ads WHERE id = '${id}'`); // sink\n"),
    (EV, "param.js", "export function calc(expression) {\n  return eval(expression); // sink\n}\n"),
    (EV, "function.js", "export const make = (body) => new Function('x', body); // sink\n"),
    (PT, "express-send-and-read.js", "app.get('/f',(req,res)=>{ res.sendFile('/data/'+req.query.name); fs.readFile(req.query.p,()=>{}); res.redirect(req.query.u); }); // sink\n"),
    (PT, "next-page-params.tsx", "import { readFile } from 'fs/promises';\nimport path from 'path';\nexport default async function Page({ params }: { params: Promise<{ slug: string }> }) {\n  const { slug } = await params;\n  const text = await readFile(path.join(process.cwd(), 'posts', `${slug}.md`), 'utf8'); // sink\n  return <p>{text}</p>;\n}\n"),
    (PT, "prefix-check-of-the-raw-text.js", "module.exports = async (req, res) => {\n  const file = req.query.file;\n  if (!file.startsWith('/data/')) return res.status(400).end();\n  res.sendFile(file); // sink\n};\n"),
    (PT, "check-of-another-path.js", "const fs = require('fs');\nconst path = require('path');\nmodule.exports = async (req, res) => {\n  const a = path.resolve('/data', req.query.a);\n  const b = path.resolve('/data', req.query.b);\n  if (!a.startsWith('/data/')) return res.status(403).end();\n  fs.createReadStream(b).pipe(res); // sink\n};\n"),
    (SF, "express-fetch.js", "app.get('/p',async(req,res)=>{ const r=await fetch(req.query.url); res.send(await r.text()); }); // sink\n"),
    (SF, "next-host-in-template.ts", "export async function GET(request: Request) {\n  const { searchParams } = new URL(request.url);\n  const host = searchParams.get('host');\n  return fetch(`https://${host}/status`); // sink\n}\n"),
    (SF, "https-is-not-an-allow-list.ts", "export async function POST(request: Request) {\n  const { webhook } = await request.json();\n  const url = new URL(webhook);\n  if (url.protocol !== 'https:') return new Response('', { status: 400 });\n  await fetch(url, { method: 'POST' }); // sink\n  return new Response('');\n}\n"),
    (SF, "axios-options.js", "module.exports = async (req, res) => {\n  const { data } = await axios({ method: 'get', url: req.body.image, responseType: 'stream' }); // sink\n  data.pipe(res);\n};\n"),
    (OR, "express-redirect.js", "app.get('/f',(req,res)=>{ res.sendFile('/data/'+req.query.name); fs.readFile(req.query.p,()=>{}); res.redirect(req.query.u); }); // sink\n"),
    (OR, "next-search-param.ts", "import { NextResponse } from 'next/server';\nexport async function GET(request: Request) {\n  const next = new URL(request.url).searchParams.get('next') ?? '/';\n  return NextResponse.redirect(new URL(next, request.url)); // sink\n}\n"),
    (OR, "next-page.tsx", "import { redirect } from 'next/navigation';\nexport default async function Page({ searchParams }: { searchParams: Promise<{ next?: string }> }) {\n  const { next = '/' } = await searchParams;\n  redirect(next); // sink\n}\n"),
    (OR, "one-slash-check.js", "module.exports = async (req, res) => {\n  const next = req.query.next;\n  if (!next.startsWith('/')) return res.redirect('/');\n  res.redirect(next); // sink\n};\n"),
    (PT, "fixed-words-for-another-value.js", "const fs = require('fs');\nmodule.exports = async (req, res) => {\n  const { lang, file } = req.query;\n  if (lang !== 'de' && lang !== 'en') return res.status(400).end();\n  res.send(fs.readFileSync(`texts/${file}`)); // sink\n};\n"),
    (PT, "fixed-word-only-in-strict-mode.js", "const fs = require('fs');\nmodule.exports = async (req, res) => {\n  const { lang, strict } = req.query;\n  if (strict && lang !== 'de') return res.status(400).end();\n  res.send(fs.readFileSync(`texts/${lang}`)); // sink\n};\n"),
    (PT, "match-that-allows-everything.js", "const fs = require('fs');\nmodule.exports = async (req, res) => {\n  const { name } = req.query;\n  if (!name.match(/^.+$/)) return res.status(400).end();\n  res.send(fs.readFileSync(`texts/${name}`)); // sink\n};\n"),
    (PT, "index-of-another-value.js", "const fs = require('fs');\nmodule.exports = async (req, res) => {\n  const { name, file } = req.query;\n  if (FILES.indexOf(name) === -1) return res.status(400).end();\n  res.send(fs.readFileSync(`texts/${file}`)); // sink\n};\n"),
    (SF, "origin-without-a-slash.js", "module.exports = async (req, res) => {\n  res.send(await (await fetch('https://a.example' + req.query.id)).text()); // sink\n};\n"),
    (SF, "joined-host.js", "module.exports = async (req, res) => {\n  res.send(await (await fetch(['https:/', req.query.host, 'status'].join('/'))).text()); // sink\n};\n"),
    (OR, "write-head.js", "module.exports = async (req, res) => {\n  res.writeHead(302, { Location: req.query.next }); // sink\n  res.end();\n};\n"),
    (OR, "set-header.js", "module.exports = async (req, res) => {\n  res.statusCode = 302;\n  res.setHeader('Location', req.query.next); // sink\n  res.end();\n};\n"),
    (OR, "set-lower-case.js", "module.exports = async (req, res) => {\n  res.status(302).set('location', req.query.next).end(); // sink\n};\n"),
    (OR, "header.js", "module.exports = async (req, res) => {\n  res.status(302).header('Location', req.query.next).end(); // sink\n};\n"),
]

# Safe: none may be reported by any rule.
GOOD = [
    (EX, "number.ts", CP + "export function logs(limit: string) {\n  execSync(`journalctl | tail -${Math.trunc(Number(limit) || 10) * 5}`); // sink\n}\n"),
    (EX, "number-param.ts", CP + "export function logs(limit: number = 10) {\n  execSync(`journalctl | tail -${limit}`); // sink\n}\n"),
    (EX, "arithmetic.js", "const { execSync } = require('child_process');\nmodule.exports = (req, res) => {\n  res.send(execSync(`tail -n ${req.query.page * 20} app.log`)); // sink\n};\n"),
    (EX, "own-script.cjs", "const path = require('path');\nconst { execSync } = require('child_process');\nfunction main() {\n  const script = path.resolve(__dirname, 'analyze.cjs');\n  execSync(`node ${script}`, { stdio: 'inherit' }); // sink\n}\nmain();\n"),
    (EX, "fixed-list.js", "const { execSync } = require('child_process');\nfunction main() {\n  const targets = ['src/a.ts', 'src/b'].join(' ');\n  execSync('npx eslint ' + targets + ' --fix'); // sink\n}\nmain();\n"),
    (EX, "platform.mjs", "import { execSync } from 'child_process';\nconst bin = process.platform === 'win32' ? 'a.cmd' : './a';\nconst args = ['--format', 'json'];\nexecSync([bin, ...args].join(' ')); // sink\n"),
    (EX, "loop-fixed.mjs", "import { execSync } from 'child_process';\nimport path from 'path';\nconst TOOLS = [{ script: 'a.mjs' }, { script: 'b.mjs' }];\nfor (const tool of TOOLS) {\n  execSync(`node \"${path.join('scripts', tool.script)}\"`); // sink\n}\n"),
    (EX, "helper-with-fixed-calls.js", "import { execSync } from 'child_process';\nfunction run(command) {\n  try {\n    return execSync(command, { encoding: 'utf8' }); // sink\n  } catch (error) {\n    return error.message;\n  }\n}\nfunction main() {\n  run('npm audit --json');\n}\nmain();\n"),
    (EX, "regular-expression.ts", "const LINK = /a(b)/g;\nfunction links(text: string) {\n  return LINK.exec(text);\n}\nexport const f = (body: string) => links(body); // sink\n"),
    (SQ, "google-ads.cjs", ADS + "const TARGETS = ['Lucia', 'Jul'];\n(async () => {\n  for (const name of TARGETS) {\n    await customer.query(`SELECT campaign.id FROM campaign WHERE campaign.name = '${name}'`); // sink\n  }\n})();\n"),
    (SQ, "google-ads-param.cjs", ADS + "async function rows(id) {\n  return customer.query(`SELECT campaign.id FROM campaign WHERE campaign.id = ${id}`); // sink\n}\nmodule.exports = rows;\n"),
    (SQ, "fixed-table.ts", PG + "const TABLES = ['users', 'orders'];\nexport async function counts() {\n  for (const t of TABLES) {\n    await pool.query(`SELECT count(*) FROM ${t}`); // sink\n  }\n}\n"),
    (SQ, "numbers.ts", PG + "export const page = (n: string) => pool.query(`SELECT * FROM t LIMIT ${Number(n)}`); // sink\n"),
    (SQ, "placeholders.ts", PG + "export const f = (ids: string[]) => pool.query(`SELECT * FROM t WHERE id IN (${ids.map((_, i) => `$${i + 1}`).join(',')})`, ids); // sink\n"),
    (SQ, "bound.ts", PG + "export const f = (n: string) => pool.query('SELECT 1 FROM t WHERE n = $1', [n]); // sink\n"),
    (MO, "payload-equals.ts", "export async function POST(request: Request) {\n  const { code } = await request.json();\n  const docs = await payload.find({ collection: 'coupons', where: { code: { equals: code }, enabled: { equals: true } }, limit: 1 }); // sink\n  return Response.json(docs);\n}\n"),
    (MO, "payload-in-and.ts", "export async function POST(request: Request) {\n  const { ids, user } = await request.json();\n  const docs = await payload.find({ collection: 'products', where: { and: [{ id: { in: ids } }, { owner: { equals: user } }] } }); // sink\n  return Response.json(docs);\n}\n"),
    (MO, "payload-data-only.ts", "export async function POST(request: Request) {\n  const body = await request.json();\n  await payload.db.updateOne({ collection: 'vendors', where: { id: { equals: 7 } }, data: { address: body.address } }); // sink\n  return Response.json({});\n}\n"),
    (MO, "typeof-guard.js", "module.exports = async (req, res) => {\n  const { email } = req.body;\n  if (typeof email !== 'string') return res.status(400).end();\n  res.json(await users.findOne({ email })); // sink\n};\n"),
    (MO, "typeof-guard-or.js", "module.exports = async (req, res) => {\n  const { email } = req.body;\n  if (!email || typeof email !== 'string') {\n    return res.status(400).end();\n  }\n  res.json(await users.findOne({ email: email.trim() })); // sink\n};\n"),
    (MO, "sql-library-value.js", "module.exports = async (req, res) => {\n  res.json(await Card.findOne({ where: { id: req.params.id, UserId: req.body.UserId } })); // sink\n};\n"),
    (TL, "own-computer.ts", "import https from 'https';\nexport const r = https.request({ host: '127.0.0.1', port: 443, rejectUnauthorized: false }); // sink\n"),
    (TL, "never-in-production.ts", "const insecure = process.env.TLS_INSECURE === 'true' && process.env.NODE_ENV !== 'production';\nexport const tls = insecure ? { rejectUnauthorized: false } : { rejectUnauthorized: true }; // sink\n"),
    (TO, "local-in-development.ts", "import https from 'https';\nif (process.env.NODE_ENV !== 'production') {\n  https.request({ host: 'localhost', port: 8443, rejectUnauthorized: false }); // sink\n}\n"),
    (TO, "local-with-variable.ts", "import https from 'https';\nconst isDev = process.env.NODE_ENV !== 'production';\nexport const r = https.request(isDev ? { host: 'localhost', rejectUnauthorized: false } : { host: 'api.example.org' }); // sink\n"),
    (HO, "csrf.ts", "const CSRF_COOKIE = 'csrf-token';\nexport const f = (res: any, t: string) => res.cookie(CSRF_COOKIE, t, { httpOnly: false, secure: true }); // sink\n"),
    (HO, "csrf-function.ts", "export async function generateCsrfToken(response: any, token: string, tokenCookie: string) {\n  response.cookies.set({ name: tokenCookie, value: token, httpOnly: false }); // sink\n}\n"),
    (HO, "consent.ts", "export const f = (res: any, v: string) => res.cookies.set('cookie-consent', v, { httpOnly: false }); // sink\n"),
    (HO, "theme.ts", "export const f = (res: any, v: string) => res.cookie('theme', v, { httpOnly: false }); // sink\n"),
    (RA, "message-id.ts", "export const m = { id: `msg_${Date.now()}_${Math.random().toString(36)}`, sender: 'a' }; // sink\n"),
    (RA, "list-key.ts", "export const messageId = `${Date.now()}-${Math.random().toString(36).slice(2)}`; // sink\n"),
    (RA, "analytics-session.ts", "export function f() {\n  let sessionId = sessionStorage.getItem('_a');\n  if (!sessionId) {\n    sessionId = `s_${Math.random().toString(36)}`; // sink\n    sessionStorage.setItem('_a', sessionId);\n  }\n  return sessionId;\n}\n"),
    (RA, "crypto-with-fallback.ts", "export function createSessionId() {\n  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {\n    return crypto.randomUUID();\n  }\n  return `s-${Date.now()}-${Math.random().toString(16)}`; // sink\n}\n"),
    (RE, "json-ld-helper.tsx", "import { safeJsonLd } from './x';\nexport const P = ({ data }: any) => <script type=\"application/ld+json\" dangerouslySetInnerHTML={{ __html: safeJsonLd(data) }} />; // sink\n"),
    (RE, "sanitized-before.tsx", "import { sanitizeHtml } from './x';\nexport function P({ html }: any) {\n  const clean = sanitizeHtml(html);\n  return <div dangerouslySetInnerHTML={{ __html: clean }} />; // sink\n}\n"),
    (RE, "escaped-list.tsx", "import { escapeHtml } from './x';\nexport const P = ({ items }: any) => <ul dangerouslySetInnerHTML={{ __html: `<li>${items.map((p: any) => `<b>${escapeHtml(p.title)}</b>`).join('')}</li>` }} />; // sink\n"),
    (RE, "fixed-script.tsx", "const key = '__FLAG';\nexport function P() {\n  const on = process.env.NEXT_PUBLIC_X === 'true';\n  return <script dangerouslySetInnerHTML={{ __html: `window[\"${key}\"]=${JSON.stringify(on)};` }} />; // sink\n}\n"),
    (RE, "script-wrapper.tsx", "export function InlineScript({ children, nonce }: any) {\n  return <script nonce={nonce} dangerouslySetInnerHTML={{ __html: children }} />; // sink\n}\n"),
    (RE, "removed-prop.tsx", "export function P(props: any) {\n  const { dangerouslySetInnerHTML, ...rest } = props; // sink\n  return <div {...rest} />;\n}\n"),
    (ST, "cleaned-state.tsx", "import DOMPurify from 'dompurify';\nimport { useState } from 'react';\nexport function W() {\n  const [body, setBody] = useState('');\n  return <div onClick={() => setBody('x')} dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(body) }} />; // sink\n}\n"),
    (DO, "policy.ts", "export function f(el: HTMLElement, html: string) {\n  const policy = getTrustedHTMLPolicy();\n  el.innerHTML = policy(html) as string; // sink\n}\n"),
    (DO, "sanitized.ts", "export function f(el: HTMLElement, html: string) {\n  el.innerHTML = sanitizeHtml(html, {}); // sink\n}\n"),
    (DO, "fixed-help.ts", "const section = '<p>Help</p>';\nexport function f() {\n  const help = `<div>${section}</div>`;\n  const div = document.createElement('div');\n  div.innerHTML = help; // sink\n}\n"),
    (DO, "copy-script.ts", "export function f(root: HTMLElement) {\n  root.querySelectorAll('script').forEach((old) => {\n    const s = document.createElement('script');\n    s.innerHTML = old.innerHTML; // sink\n  });\n}\n"),
    (SQ, "google-ads-by-path.cjs", ADS.replace("'google-ads-api'", "'./node_modules/google-ads-api'") + "const fs = require('fs');\nconst plan = JSON.parse(fs.readFileSync('plan.json', 'utf8'));\ncustomer.query(`SELECT campaign.id FROM campaign WHERE campaign.id = ${plan.id}`); // sink\n"),
    (HO, "visitor.ts", "export const f = (res: any, v: string) => res.cookies.set(COOKIE_VISITOR_ID, v, { httpOnly: false }); // sink\n"),
    (RE, "helper-that-cleans.tsx", "import { escapeHtml } from './x';\nfunction build(items: any[]) {\n  const parts: string[] = [];\n  items.forEach((item) => parts.push(`<li>${escapeHtml(item.label)}</li>`));\n  return `<ul>${parts.join('')}</ul>`;\n}\nexport const P = ({ items }: { items: any[] }) => <div dangerouslySetInnerHTML={{ __html: build(items) }} />; // sink\n"),
    (RE, "memo-that-cleans.tsx", "import { useMemo } from 'react';\nexport function P({ html }: { html: string }) {\n  const clean = useMemo(() => {\n    return trustedTypesHelpers.createHTML(html);\n  }, [html]);\n  return <div dangerouslySetInnerHTML={{ __html: clean }} />; // sink\n}\n"),
    (EV, "fixed.js", "const SOURCE = 'return 1';\nmodule.exports = new Function(SOURCE); // sink\n"),
    (PT, "basename.js", "const fs = require('fs');\nconst path = require('path');\nmodule.exports = async (req, res) => {\n  res.sendFile(path.join('/data', path.basename(req.query.name))); // sink\n};\n"),
    (PT, "root-option.js", "module.exports = async (req, res) => {\n  res.sendFile(req.params.name, { root: '/data' }); // sink\n};\n"),
    (PT, "resolved-and-compared.js", "const fs = require('fs');\nconst path = require('path');\nconst ROOT = path.resolve('/data');\nmodule.exports = async (req, res) => {\n  const file = path.resolve(ROOT, req.query.file);\n  if (!file.startsWith(ROOT + path.sep)) {\n    return res.status(403).end();\n  }\n  fs.createReadStream(file).pipe(res); // sink\n};\n"),
    (PT, "file-from-database.ts", "import fs from 'fs';\nexport async function GET(request: Request, { params }: { params: Promise<{ id: string }> }) {\n  const { id } = await params;\n  const doc = await documents.findById(id);\n  return new Response(fs.readFileSync(doc.path)); // sink\n}\n"),
    (SF, "fixed-origin.js", "module.exports = async (req, res) => {\n  res.json(await (await fetch(`https://api.example.com/x?q=${req.query.q}`)).json()); // sink\n};\n"),
    (SF, "base-from-settings.ts", "export async function POST(request: Request, { params }: { params: Promise<{ id: string }> }) {\n  const { id } = await params;\n  const body = await request.json();\n  return fetch(`${process.env.API_URL}/members/${id}`, { method: 'POST', body: JSON.stringify(body) }); // sink\n}\n"),
    (SF, "host-allow-list.js", "const HOSTS = new Set(['cdn.example.com']);\nmodule.exports = async (req, res) => {\n  const { url } = req.query;\n  const parsed = new URL(url);\n  if (!HOSTS.has(parsed.hostname)) return res.status(400).end();\n  res.send(await (await fetch(url)).text()); // sink\n};\n"),
    (SF, "fixed-host-option.js", "const https = require('https');\nmodule.exports = async (req, res) => {\n  const options = { hostname: 'api.example.com', path: '/x?q=' + req.query.q, headers: req.headers };\n  https.request(options, (r) => r.pipe(res)).end(); // sink\n};\n"),
    (OR, "fixed-prefix.js", "module.exports = async (req, res) => {\n  res.redirect('/members/' + req.params.id); // sink\n};\n"),
    (OR, "next-login.ts", "import { NextResponse } from 'next/server';\nexport async function GET(request: Request) {\n  const login = new URL('/login', request.url);\n  login.searchParams.set('next', new URL(request.url).searchParams.get('next') ?? '/');\n  return NextResponse.redirect(login); // sink\n}\n"),
    (OR, "same-site-check.js", "module.exports = async (req, res) => {\n  const next = req.query.next;\n  const target = next.startsWith('/') && !next.startsWith('//') ? next : '/';\n  res.redirect(target); // sink\n};\n"),
    (OR, "same-address-over-https.js", "module.exports = async (req, res) => {\n  res.redirect(301, 'https://' + req.headers.host + req.url); // sink\n};\n"),
    (PT, "fixed-words-refused.js", "const fs = require('fs');\nmodule.exports = async (req, res) => {\n  const { lang } = req.query;\n  if (lang !== 'de' && lang !== 'en') return res.status(400).end();\n  res.send(fs.readFileSync(`texts/${lang}.json`)); // sink\n};\n"),
    (PT, "fixed-words-accepted.js", "const fs = require('fs');\nmodule.exports = async (req, res) => {\n  const { lang } = req.query;\n  if (lang === 'de' || lang === 'en') {\n    res.send(fs.readFileSync(`texts/${lang}.json`)); // sink\n  }\n};\n"),
    (PT, "match.js", "const fs = require('fs');\nmodule.exports = async (req, res) => {\n  const { slug } = req.params;\n  if (!slug.match(/^[a-z0-9-]+$/)) return res.status(400).end();\n  res.send(fs.readFileSync(`texts/${slug}.md`)); // sink\n};\n"),
    (PT, "index-of.js", "const fs = require('fs');\nmodule.exports = async (req, res) => {\n  const { file } = req.query;\n  if (FILES.indexOf(file) === -1) return res.status(400).end();\n  res.send(fs.readFileSync(`texts/${file}`)); // sink\n};\n"),
    (SF, "one-fixed-address.js", "module.exports = async (req, res) => {\n  const { u } = req.query;\n  if (u !== 'https://a.example/x') return res.status(400).end();\n  res.send(await (await fetch(u)).text()); // sink\n};\n"),
    (SF, "joined-parts.js", "module.exports = async (req, res) => {\n  res.send(await (await fetch(['https://a.example', 'u', req.params.id].join('/'))).text()); // sink\n};\n"),
    (SF, "concat.js", "module.exports = async (req, res) => {\n  res.send(await (await fetch('https://a.example/'.concat(req.params.id))).text()); // sink\n};\n"),
    (OR, "location-with-fixed-prefix.js", "module.exports = async (req, res) => {\n  res.writeHead(302, { Location: '/members/' + req.params.id }); // sink\n  res.end();\n};\n"),
]

# Dangerous code that Semgrep's analysis does not follow. Move a case to BAD when it starts to be found.
KNOWN_GAPS = [
    (DO, "error-in-handler.js", "document.addEventListener('click', async function () {\n  const resultEl = document.getElementById('r');\n  try {\n    let data;\n    try { data = JSON.parse('{}'); } catch (parseError) { console.warn(parseError); }\n    console.log(data);\n  } catch (error) {\n    console.error('failed', error);\n    resultEl.innerHTML = `\n      <div>Error: ${error.message || 'Unknown'}</div>`; // sink\n  }\n});\n"),
    (SF, "through-a-helper.js", "function load(url) {\n  return fetch(url); // sink\n}\nmodule.exports = async (req, res) => {\n  res.send(await (await load(req.query.url)).text());\n};\n"),
    # Semgrep does not look into a function that is assigned directly to a class field, whatever the rule.
    (PT, "class-field.js", "const fs = require('fs');\nclass C {\n  get = async (req, res) => {\n    res.send(fs.readFileSync('d/' + req.params.f)); // sink\n  };\n}\nmodule.exports = C;\n"),
    (SF, "class-field.js", "class C {\n  get = async (req, res) => {\n    res.send(await (await fetch(req.query.url)).text()); // sink\n  };\n}\nmodule.exports = C;\n"),
    (OR, "class-field.js", "class C {\n  get = async (req, res) => {\n    res.redirect(req.query.next); // sink\n  };\n}\nmodule.exports = C;\n"),
]


def sink_line(code: str) -> int:
    (line,) = [number for number, text in enumerate(code.splitlines(), 1) if text.endswith("// sink")]
    return line


def test_every_rule_with_a_data_flow_has_dangerous_and_safe_cases() -> None:
    assert len({(rule, name) for rule, name, _ in BAD}) == len(BAD)
    assert len({(rule, name) for rule, name, _ in GOOD}) == len(GOOD)
    assert {rule for rule, _, _ in BAD} == {rule for rule, _, _ in GOOD} <= set(semgrep_adapter.catalog())
    for _, _, code in BAD + GOOD + KNOWN_GAPS:
        sink_line(code)


def test_only_names_reserved_by_test_tools_are_left_out() -> None:
    names = {"src/a.ts", "app/test/page.tsx", "tests/run.js", "src/latest.spec-sheet.ts", "src/contest.ts"}
    left_out = {"src/a.test.ts", "src/b.spec.tsx", "src/__tests__/c.ts", "__mocks__/d.js"}
    assert semgrep_adapter.required_files(frozenset(names | left_out)) == names


def test_live_dangerous_code_is_found_and_safe_code_is_quiet(tmp_path_factory: pytest.TempPathFactory) -> None:
    executable = live_tool("LEAS_TEST_SEMGREP")
    registration = register(ToolId.SEMGREP, executable, tmp_path_factory.mktemp("register"))
    root = tmp_path_factory.mktemp("accuracy").resolve()
    for folder, table in (("bad", BAD), ("good", GOOD), ("gap", KNOWN_GAPS)):
        for rule, name, code in table:
            path = root / folder / rule / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(code.encode())
    ignored = root / "src" / "__tests__" / "helper.js"
    ignored.parent.mkdir(parents=True)
    ignored.write_bytes(b"module.exports = (code) => eval(code);\n")
    key = secrets.token_bytes(32)
    outcome = scan(
        requirement=requirement(Method.SEMGREP), policy_fingerprint="0" * 64, root=root,
        snapshot=collect(root, key, 120), key=key, registration=registration, environment=None,
        runs=tmp_path_factory.mktemp("runs"), timeout=900, stage_timeout=120,
    )
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    found = {(f.location.path, f.rule_id, f.location.line) for f in outcome.findings}
    missed = [name for rule, name, code in BAD if not any(
        (f"bad/{rule}/{name}", rule, line) in found
        for line in range(max(1, sink_line(code) - 3), sink_line(code) + 1)
    )]
    noise = sorted(entry for entry in found if not entry[0].startswith("bad/"))
    found_after_all = noise and [entry for entry in noise if entry[0].startswith("gap/")]
    # One problem gives one finding, of the rule that fits best (semgrep.REPLACES, OUTERMOST_ONLY).
    per_file = Counter((path, rule) for path, rule, _ in found if path.startswith("bad/"))
    doubled = sorted(key for key, count in per_file.items() if count > 1)
    replaced = sorted(
        (path, rule) for path, rule in per_file if semgrep_adapter.REPLACES.get(path.split("/")[1]) == rule
    )
    assert (missed, noise, doubled, replaced) == ([], [], [], []), f"known gaps that are found now: {found_after_all}"


def test_live_benchmark_detector_fixture_thresholds(tmp_path_factory: pytest.TempPathFactory) -> None:
    registration = register(
        ToolId.SEMGREP, live_tool("LEAS_TEST_SEMGREP"), tmp_path_factory.mktemp("detector-register"),
    )
    root = tmp_path_factory.mktemp("detector-fixtures").resolve()
    fixtures = Path(__file__).with_name("fixtures")
    rules = {
        "redos": "leas-regex-backtracking-on-input",
        "open-redirect": "leas-open-redirect-normalized-path",
    }
    for family in rules:
        shutil.copytree(fixtures / family, root / family)
    key = secrets.token_bytes(32)
    outcome = scan(
        requirement=requirement(Method.SEMGREP), policy_fingerprint="0" * 64, root=root,
        snapshot=collect(root, key, 120), key=key, registration=registration, environment=None,
        runs=tmp_path_factory.mktemp("detector-runs"), timeout=900, stage_timeout=120,
    )
    assert outcome.evidence.observation == Observation.SCAN_COMPLETED, outcome.evidence.detail
    findings = outcome.findings or ()
    for family, rule in rules.items():
        vulnerable = {file.relative_to(root).as_posix() for file in (root / family / "vulnerable").iterdir()}
        safe = {file.relative_to(root).as_posix() for file in (root / family / "safe").iterdir()}
        assert len(vulnerable) >= 5 and len(safe) >= 5
        detected = {f.location.path for f in findings if f.rule_id == rule and f.location is not None}
        assert detected == vulnerable
