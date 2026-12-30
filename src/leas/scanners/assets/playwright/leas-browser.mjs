// LEAS browser runner for the playwright and axe-core methods.
//
// Usage: node leas-browser.mjs <config.json>
//
// The runner loads playwright-core and axe-core from the registered, hash-pinned toolchain,
// starts a headless browser with a fresh profile, and visits only the configured pages of
// one origin. Every request to another origin is refused. The results file holds counts,
// HTTP status codes, LEAS-defined categories and axe rule identifiers only: page text,
// HTML, selectors and error messages never leave this process.
//
// Exit status: 0 when the results file was written (with or without findings, including
// when the browser could not be started), 2 for an invalid configuration, 1 otherwise.

import { readFileSync, renameSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { isAbsolute, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const CONFIG_FORMAT = 'leas-browser-config/1';
const RESULTS_FORMAT = 'leas-browser-results/1';
const CONFIG_KEYS = [
  'format', 'base_url', 'paths', 'method', 'channel', 'toolchain', 'axe_tags',
  'page_timeout_ms', 'launch_timeout_ms', 'results',
];
const METHODS = new Set(['playwright', 'axe-core']);
const CHANNELS = new Set(['msedge', 'chrome']);
const BASE_URL = /^https?:\/\/[^\s/?#@\\]+$/;
const URL_PATH = /^\/[^\s?#\x00-\x1f\x7f\\]{0,2047}$/;
const AXE_TAG = /^[a-z0-9][a-z0-9.-]{0,63}$/;
const AXE_RULE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const AXE_HELP = /^https:\/\/dequeuniversity\.com\/rules\/axe\/(\d{1,3}\.\d{1,3})\/([a-z0-9-]{1,64})(?:\?[A-Za-z0-9=&_.-]{0,200})?$/;
const IMPACTS = new Set(['critical', 'serious', 'moderate', 'minor']);
const ERROR_NAMES = new Set([
  'Error', 'TypeError', 'ReferenceError', 'SyntaxError', 'RangeError', 'URIError',
  'EvalError', 'AggregateError', 'DOMException',
]);
// Chromium network error codes mapped to LEAS categories; anything else is 'network-error'.
const NET_ERRORS = new Map([
  ['ERR_CONNECTION_REFUSED', 'connection-refused'],
  ['ERR_CONNECTION_RESET', 'connection-reset'],
  ['ERR_CONNECTION_CLOSED', 'connection-reset'],
  ['ERR_CONNECTION_ABORTED', 'connection-reset'],
  ['ERR_CONNECTION_FAILED', 'connection-refused'],
  ['ERR_ADDRESS_UNREACHABLE', 'unreachable'],
  ['ERR_ADDRESS_INVALID', 'unreachable'],
  ['ERR_NETWORK_ACCESS_DENIED', 'unreachable'],
  ['ERR_NAME_NOT_RESOLVED', 'name-not-resolved'],
  ['ERR_TIMED_OUT', 'timeout'],
  ['ERR_CONNECTION_TIMED_OUT', 'timeout'],
  ['ERR_EMPTY_RESPONSE', 'empty-response'],
  ['ERR_INVALID_RESPONSE', 'invalid-response'],
  ['ERR_INVALID_HTTP_RESPONSE', 'invalid-response'],
  ['ERR_RESPONSE_HEADERS_TRUNCATED', 'invalid-response'],
  ['ERR_TOO_MANY_REDIRECTS', 'redirect-loop'],
  ['ERR_UNSAFE_REDIRECT', 'blocked-origin'],
  ['ERR_BLOCKED_BY_CLIENT', 'blocked-origin'],
  ['ERR_ABORTED', 'aborted'],
]);
const SETTLE_MS = 3000;
const AXE_FRAME_WAIT_MS = 5000;

class ConfigError extends Error {}

function report(error) {
  // Diagnostics for operators running the script by hand; LEAS never reads stderr.
  process.stderr.write(`leas-browser: ${error && error.stack ? error.stack : String(error)}\n`);
}

function integer(value, low, high) {
  return Number.isInteger(value) && value >= low && value <= high;
}

function loadConfig(file) {
  const config = JSON.parse(readFileSync(file, 'utf8'));
  if (config === null || typeof config !== 'object' || Array.isArray(config)) {
    throw new ConfigError('configuration is not an object');
  }
  const keys = Object.keys(config).sort();
  if (keys.join(',') !== [...CONFIG_KEYS].sort().join(',')) {
    throw new ConfigError('configuration keys are not the expected set');
  }
  const ok = config.format === CONFIG_FORMAT
    && typeof config.base_url === 'string' && BASE_URL.test(config.base_url)
    && Array.isArray(config.paths) && config.paths.length >= 1 && config.paths.length <= 50
    && config.paths.every((path) => typeof path === 'string' && URL_PATH.test(path))
    && METHODS.has(config.method)
    && CHANNELS.has(config.channel)
    && typeof config.toolchain === 'string' && isAbsolute(config.toolchain)
    && Array.isArray(config.axe_tags) && config.axe_tags.length >= 1
    && config.axe_tags.every((tag) => typeof tag === 'string' && AXE_TAG.test(tag))
    && integer(config.page_timeout_ms, 1000, 600000)
    && integer(config.launch_timeout_ms, 1000, 600000)
    && typeof config.results === 'string' && isAbsolute(config.results);
  if (!ok) {
    throw new ConfigError('configuration values are invalid');
  }
  return config;
}

function packageVersion(toolchain, name) {
  const manifest = JSON.parse(
    readFileSync(join(toolchain, 'node_modules', name, 'package.json'), 'utf8'),
  );
  if (typeof manifest.version !== 'string') {
    throw new Error(`${name} has no version`);
  }
  return manifest.version;
}

// Requests that bypass request interception (preconnect, DNS prefetch, browser services)
// are sent to this local proxy, which accepts and immediately drops every connection.
function startSink() {
  return new Promise((resolve, reject) => {
    const sockets = new Set();
    const sink = { connections: 0, server: null };
    const server = createServer((socket) => {
      sink.connections += 1;
      sockets.add(socket);
      socket.on('error', () => {});
      socket.on('close', () => sockets.delete(socket));
      socket.destroy();
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      sink.server = server;
      sink.port = server.address().port;
      sink.close = () => new Promise((done) => {
        for (const socket of sockets) socket.destroy();
        server.close(() => done());
      });
      resolve(sink);
    });
  });
}

function browserArgs(base, sink) {
  // No host name other than the configured one (and the local sink) can be resolved.
  const excluded = new Set([base.hostname, '127.0.0.1']);
  const rules = ['MAP * ~NOTFOUND', ...[...excluded].map((host) => `EXCLUDE ${host}`)].join(' , ');
  // Only the configured origin is reached directly; loopback is not implicitly bypassed.
  return [
    `--host-resolver-rules=${rules}`,
    `--proxy-server=http://127.0.0.1:${sink.port}`,
    `--proxy-bypass-list=<-loopback>;${base.host}`,
    '--disable-background-networking',
    '--disable-component-update',
    '--disable-domain-reliability',
    '--disable-sync',
    '--no-first-run',
    '--no-default-browser-check',
    '--no-pings',
  ];
}

function sameOrigin(url, base) {
  try {
    return new URL(url).origin === base.origin;
  } catch {
    return false;
  }
}

function sameSocketOrigin(url, base) {
  try {
    const parsed = new URL(url);
    const scheme = { 'ws:': 'http:', 'wss:': 'https:' }[parsed.protocol];
    if (!scheme) return false;
    parsed.protocol = scheme;
    return parsed.origin === base.origin;
  } catch {
    return false;
  }
}

function navigationFailure(error) {
  if (error && error.name === 'TimeoutError') return 'timeout';
  const match = /net::(ERR_[A-Z_]+)/.exec(String(error && error.message));
  if (match) return NET_ERRORS.get(match[1]) ?? 'network-error';
  return 'other';
}

function summarizeAxe(raw, expectedVersion) {
  if (raw === null || typeof raw !== 'object' || raw.version !== expectedVersion
      || !Array.isArray(raw.violations)) {
    throw new Error('axe returned an unexpected result');
  }
  const seen = new Set();
  return raw.violations.map((violation) => {
    const id = violation && violation.id;
    if (typeof id !== 'string' || !AXE_RULE.test(id) || seen.has(id)) {
      throw new Error('axe returned an unexpected rule');
    }
    seen.add(id);
    const impact = IMPACTS.has(violation.impact) ? violation.impact : null;
    if (!integer(violation.nodes, 1, 1000000)) {
      throw new Error('axe returned an unexpected node count');
    }
    const help = typeof violation.help_url === 'string' ? AXE_HELP.exec(violation.help_url) : null;
    const helpUrl = help && help[2] === id
      ? `https://dequeuniversity.com/rules/axe/${help[1]}/${id}`
      : null;
    return { id, impact, nodes: violation.nodes, help_url: helpUrl };
  });
}

async function runAxe(page, source, tags, version) {
  try {
    for (const frame of page.frames()) {
      try {
        await frame.evaluate(source);
      } catch {
        // Detached, blocked or cross-origin error frames cannot host axe; axe reports them.
      }
    }
    // Only rule identifiers, impacts, node counts and help links leave the page.
    const raw = await page.evaluate(async ({ tags, frameWaitTime }) => {
      const result = await window.axe.run(document, {
        runOnly: { type: 'tag', values: tags },
        resultTypes: ['violations'],
        frameWaitTime,
      });
      return {
        version: result.testEngine && result.testEngine.version,
        violations: result.violations.map((v) => ({
          id: v.id,
          impact: v.impact,
          nodes: Array.isArray(v.nodes) ? v.nodes.length : 0,
          help_url: v.helpUrl,
        })),
      };
    }, { tags, frameWaitTime: AXE_FRAME_WAIT_MS });
    return { status: 'ok', violations: summarizeAxe(raw, version) };
  } catch (error) {
    report(error);
    return { status: 'failed', violations: [] };
  }
}

async function visit(browser, base, path, config, axe) {
  const record = {
    path,
    navigation: 'failed',
    failure: null,
    status: null,
    page_errors: {},
    console_errors: 0,
    blocked_requests: 0,
    axe: null,
  };
  const blocked = new Set();
  const consoleErrors = [];
  let documentUrl = null;
  const context = await browser.newContext({
    acceptDownloads: false,
    serviceWorkers: 'block',
    permissions: [],
  });
  try {
    context.setDefaultTimeout(config.page_timeout_ms);
    context.setDefaultNavigationTimeout(config.page_timeout_ms);
    await context.route('**/*', async (route) => {
      const url = route.request().url();
      try {
        if (sameOrigin(url, base)) {
          await route.continue();
          return;
        }
        record.blocked_requests += 1;
        blocked.add(url);
        await route.abort('blockedbyclient');
      } catch {
        // The page or context closed while the request was pending.
      }
    });
    await context.routeWebSocket(/.*/, (socket) => {
      if (sameSocketOrigin(socket.url(), base)) {
        socket.connectToServer();
        return;
      }
      record.blocked_requests += 1;
      socket.close({ code: 1008 }).catch(() => {});
    });
    const page = await context.newPage();
    let foreignNavigation = false;
    // Routing does not see redirect hops; the sink proxy refuses those to other origins.
    context.on('request', (request) => {
      if (request.redirectedFrom() === null || sameOrigin(request.url(), base)) return;
      record.blocked_requests += 1;
      blocked.add(request.url());
      try {
        if (request.isNavigationRequest() && request.frame() === page.mainFrame()) {
          foreignNavigation = true;
        }
      } catch {
        // Requests without a frame (workers) cannot redirect the page itself.
      }
    });
    // Popups are closed; their requests are still subject to the origin rule above.
    context.on('page', (other) => {
      if (other !== page) other.close().catch(() => {});
    });
    page.on('pageerror', (error) => {
      const name = error && ERROR_NAMES.has(error.name) ? error.name : 'other';
      record.page_errors[name] = (record.page_errors[name] ?? 0) + 1;
    });
    page.on('console', (message) => {
      if (message.type() !== 'error') return;
      const location = message.location();
      consoleErrors.push({
        url: location ? location.url : '',
        // Chromium's own report of a failed resource load; only this boolean is kept.
        loadFailure: message.text().startsWith('Failed to load resource:'),
      });
    });
    // Concatenation, not URL resolution, keeps paths such as //host/x on the configured origin.
    const target = `${base.origin}${path}`;
    if (!sameOrigin(target, base)) {
      record.failure = 'invalid-path';
      return record;
    }
    let response;
    try {
      response = await page.goto(target, { waitUntil: 'load' });
    } catch (error) {
      record.failure = foreignNavigation ? 'blocked-origin' : navigationFailure(error);
      return record;
    }
    if (response === null) {
      record.failure = 'no-response';
      return record;
    }
    if (foreignNavigation || !sameOrigin(response.url(), base)) {
      record.failure = 'blocked-origin';
      return record;
    }
    record.navigation = 'ok';
    record.status = response.status();
    documentUrl = response.url();
    await page.waitForLoadState('networkidle', {
      timeout: Math.min(SETTLE_MS, config.page_timeout_ms),
    }).catch(() => {});
    if (axe !== null && record.status < 400) {
      record.axe = await runAxe(page, axe.source, config.axe_tags, axe.version);
    }
    return record;
  } finally {
    await context.close().catch(() => {});
    // Load failures caused by the LEAS origin restriction, or the failed status of the page
    // itself (already reported as its HTTP status), are not counted as console errors.
    record.console_errors = consoleErrors.filter((entry) => !(entry.loadFailure && (
      blocked.has(entry.url)
      || (entry.url === documentUrl && record.status !== null && record.status >= 400)
    ))).length;
  }
}

function writeResults(file, results) {
  const temporary = `${file}.partial`;
  writeFileSync(temporary, JSON.stringify(results), { encoding: 'utf8', flag: 'wx' });
  renameSync(temporary, file);
}

async function main() {
  if (process.argv.length !== 3) {
    throw new ConfigError('expected exactly one configuration file argument');
  }
  let config;
  try {
    config = loadConfig(process.argv[2]);
  } catch (error) {
    throw error instanceof ConfigError ? error : new ConfigError('configuration is unreadable');
  }
  const base = new URL(config.base_url);
  const playwrightVersion = packageVersion(config.toolchain, 'playwright-core');
  const axeVersion = packageVersion(config.toolchain, 'axe-core');
  const { chromium } = await import(
    pathToFileURL(join(config.toolchain, 'node_modules', 'playwright-core', 'index.mjs')).href
  );
  const axe = config.method === 'axe-core'
    ? {
      source: readFileSync(join(config.toolchain, 'node_modules', 'axe-core', 'axe.min.js'), 'utf8'),
      version: axeVersion,
    }
    : null;
  const results = {
    format: RESULTS_FORMAT,
    status: 'completed',
    method: config.method,
    channel: config.channel,
    browser_version: null,
    playwright_version: playwrightVersion,
    axe_version: axeVersion,
    sink_connections: 0,
    pages: [],
  };
  const sink = await startSink();
  try {
    let browser;
    try {
      browser = await chromium.launch({
        channel: config.channel,
        headless: true,
        chromiumSandbox: true,
        timeout: config.launch_timeout_ms,
        args: browserArgs(base, sink),
        handleSIGINT: false,
        handleSIGTERM: false,
        handleSIGHUP: false,
      });
    } catch (error) {
      report(error);
      results.status = 'browser-unavailable';
      writeResults(config.results, results);
      return;
    }
    try {
      results.browser_version = browser.version();
      for (const path of config.paths) {
        results.pages.push(await visit(browser, base, path, config, axe));
      }
    } finally {
      await browser.close().catch(() => {});
    }
  } finally {
    await sink.close();
  }
  results.sink_connections = sink.connections;
  writeResults(config.results, results);
}

main().then(
  () => process.exit(0),
  (error) => {
    report(error);
    process.exit(error instanceof ConfigError ? 2 : 1);
  },
);
