// LEAS bounded load check, authored by LEAS and run by the k6 adapter.
// It reads only the LEAS configuration file named by LEAS_K6_CONFIG and sends GET
// requests only to the configured base URL; it never loads project code.
import http from 'k6/http';
import exec from 'k6/execution';
import { sleep } from 'k6';
import { Counter } from 'k6/metrics';

const BASE_URL = /^https?:\/\/[^\s/?#@\\]+$/;
const URL_PATH = /^\/[^\s?#\x00-\x1f\x7f\\]{0,2047}$/;

function fail(reason) {
  throw new Error(`LEAS: ${reason}`);
}

function integer(value, low, high) {
  if (!Number.isInteger(value) || value < low || value > high) {
    fail('invalid load configuration');
  }
  return value;
}

// A stepped load: 2 to 6 virtual user counts, each larger than the one before.
function loadSteps(value) {
  if (!Array.isArray(value) || value.length < 2 || value.length > 6) {
    fail('invalid load steps');
  }
  value.forEach((users, index) => {
    integer(users, 1, 500);
    if (index > 0 && users <= value[index - 1]) {
      fail('invalid load steps');
    }
  });
  return value;
}

function loadConfig() {
  const name = __ENV.LEAS_K6_CONFIG;
  if (typeof name !== 'string' || name === '') {
    fail('load configuration missing');
  }
  const raw = JSON.parse(open(name));
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    fail('invalid load configuration');
  }
  if (typeof raw.base_url !== 'string' || !BASE_URL.test(raw.base_url)) {
    fail('invalid base URL');
  }
  if (!Array.isArray(raw.paths) || raw.paths.length < 1 || raw.paths.length > 50) {
    fail('invalid path list');
  }
  const rate = raw.max_error_rate;
  if (typeof rate !== 'number' || !(rate >= 0 && rate <= 0.5)) {
    fail('invalid error rate');
  }
  // Steps replace the one constant number of virtual users.
  const stepped = raw.steps !== undefined;
  if (stepped && raw.vus !== undefined) {
    fail('invalid load configuration');
  }
  return {
    baseUrl: raw.base_url,
    paths: raw.paths.map((path) => {
      if (typeof path !== 'string' || !URL_PATH.test(path)) {
        fail('invalid path');
      }
      return path;
    }),
    vus: stepped ? null : integer(raw.vus, 1, 500),
    steps: stepped ? loadSteps(raw.steps) : null,
    durationSeconds: integer(raw.duration_seconds, 5, 600),
    gracefulStopSeconds: integer(raw.graceful_stop_seconds, 1, 300),
    requestTimeoutMs: integer(raw.request_timeout_ms, 1000, 300000),
    p95Ms: integer(raw.p95_ms, 50, 60000),
    thinkMs: integer(raw.think_ms, 0, 60000),
    maxErrorRate: rate,
  };
}

// Answers are counted by class, so rate limiting (429) is told apart from real failures.
const CLASSES = ['2xx', '3xx', '4xx', '429', '5xx', 'other'];

function statusClass(status) {
  if (status === 429) {
    return '429';
  }
  if (status >= 200 && status < 600) {
    return `${Math.floor(status / 100)}xx`;
  }
  return 'other';
}

const config = loadConfig();
const prefix = `${config.baseUrl}/`;
// The base URL has no path and every path is absolute, so the authority cannot change.
const targets = config.paths.map((path, index) => {
  const url = config.baseUrl + path;
  if (!url.startsWith(prefix)) {
    fail('refusing a URL outside the environment');
  }
  return { tag: `p${index}`, url };
});

// A stepped load runs one scenario per step, s0 first, and k6 tags every sample with the
// name of its scenario, which keeps the steps apart.
const groups = config.steps === null
  ? ['']
  : config.steps.map((users, index) => `,scenario:s${index}`);

// Thresholds are per path, and per step of a stepped load, so k6's verdict matches the
// adapter's reading. They also make k6 export those submetrics, including any with no samples.
const thresholds = {};
for (const group of groups) {
  for (const target of targets) {
    const tags = `leas_path:${target.tag}${group}`;
    thresholds[`http_reqs{${tags}}`] = ['count>0'];
    thresholds[`leas_responses{${tags}}`] = ['count>0'];
    thresholds[`http_req_failed{${tags}}`] = [`rate<=${config.maxErrorRate}`];
    thresholds[`http_req_duration{${tags}}`] = [`p(95)<=${config.p95Ms}`];
    // Never crossed; they only make k6 export the count of each answer class.
    for (const name of CLASSES) {
      thresholds[`leas_responses{${tags},leas_class:${name}}`] = ['count>=0'];
    }
  }
}

function constantLoad(vus) {
  return {
    executor: 'constant-vus',
    vus,
    duration: `${config.durationSeconds}s`,
    gracefulStop: `${config.gracefulStopSeconds}s`,
  };
}

const scenarios = {};
if (config.steps === null) {
  scenarios.leas = constantLoad(config.vus);
} else {
  // A step starts only once the previous one, with its graceful stop, has ended.
  const stepSeconds = config.durationSeconds + config.gracefulStopSeconds;
  config.steps.forEach((users, index) => {
    scenarios[`s${index}`] = Object.assign(constantLoad(users), {
      startTime: `${index * stepSeconds}s`,
    });
  });
}

export const options = {
  scenarios,
  thresholds,
  maxRedirects: 0,
  discardResponseBodies: true,
  insecureSkipTLSVerify: false,
  throw: false,
  userAgent: 'LEAS-load-check',
};

// Requests that received any HTTP response, as opposed to transport failures.
const responses = new Counter('leas_responses');

export default function () {
  const deadline = exec.scenario.startTime + config.durationSeconds * 1000;
  const count = targets.length;
  // Each VU and iteration starts at a different path so slow paths cannot starve others.
  const offset = (exec.vu.idInTest + exec.vu.iterationInScenario) % count;
  for (let step = 0; step < count; step += 1) {
    // No request starts after the configured duration; in-flight requests may finish.
    if (Date.now() >= deadline) {
      return;
    }
    const target = targets[(offset + step) % count];
    const response = http.get(target.url, {
      tags: { leas_path: target.tag },
      timeout: `${config.requestTimeoutMs}ms`,
      redirects: 0,
    });
    if (response.status !== 0) {
      responses.add(1, { leas_path: target.tag, leas_class: statusClass(response.status) });
    }
    // The pause between page views; a refused or reset connection fails instantly, so
    // always back off then instead of spinning. No pause runs past the load window.
    const pause = response.status === 0 ? Math.max(config.thinkMs, 100) : config.thinkMs;
    const left = deadline - Date.now();
    if (pause > 0 && left > 0) {
      sleep(Math.min(pause, left) / 1000);
    }
  }
}
