#!/usr/bin/env node
/**
 * Uptime + enquiry-path monitor for iprani.com.
 *
 * Runs read-only checks against the live site and the Netlify enquiry
 * endpoint. Nothing here sends a real enquiry, so the firm's inbox never
 * receives synthetic leads.
 *
 * Alerting is de-duplicated through the open/closed state of a single
 * labelled GitHub issue. That issue *is* the memory: a failure only emails
 * when it opens the issue, and a recovery only emails when it closes it.
 * There is no state file to keep in sync.
 *
 * TLS is validated strictly everywhere. There is deliberately no
 * `rejectUnauthorized: false` and no NODE_TLS_REJECT_UNAUTHORIZED in this
 * repo -- a bad certificate must fail a check, because that was one of the
 * real incidents this monitor exists to catch.
 */

import tls from 'node:tls';
import dns from 'node:dns/promises';

// Targets are overridable so a deliberate failure can be injected from the
// workflow (via workflow_dispatch inputs) to prove the alarm actually fires,
// without editing committed code. The defaults are the real targets.
const SITE = process.env.MONITOR_SITE || 'https://iprani.com';
const API = process.env.MONITOR_API || 'https://iprani.netlify.app/api/contact';
const APEX = process.env.MONITOR_APEX || 'iprani.com';

// GitHub Pages apex addresses. Drift away from these means DNS was repointed.
const PAGES_IPS = [
  '185.199.108.153',
  '185.199.109.153',
  '185.199.110.153',
  '185.199.111.153',
];

// Raising this via env is the cheapest way to force a real TLS failure during
// an alarm test. It only ever makes the check stricter, never laxer.
const TLS_MIN_DAYS = Math.max(14, Number(process.env.MONITOR_TLS_MIN_DAYS) || 0);
const HTTP_TIMEOUT_MS = 20000;

// `full` adds the once-daily Resend domain check.
const MODE = process.env.MONITOR_MODE === 'full' ? 'full' : 'core';

const ALERT_TO = (process.env.ALERT_TO || 'ipr@iprani.com,legal.iprani@gmail.com')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
const ALERT_FROM = process.env.ALERT_FROM || 'IP Rani Monitor <alerts@iprani.com>';

/**
 * Flatten an error into something a human reading an alert email can act on.
 * Node's fetch reports almost everything as a bare "fetch failed" and hides the
 * real reason (DNS failure, certificate expired, connection refused) on
 * `cause`, so walk the chain and keep the error codes.
 */
function describeError(err) {
  const parts = [];
  let cur = err;
  const seen = new Set();
  while (cur && !seen.has(cur)) {
    seen.add(cur);
    const code = cur.code ? ` [${cur.code}]` : '';
    const msg = (cur.message || '').trim();
    if (msg || code) parts.push(`${msg || cur.name || 'error'}${code}`);
    cur = cur.cause;
  }
  return parts.join(' <- ') || 'unknown error';
}

/** Fetch with an explicit timeout; a hang must read as a failure, not a stall. */
async function httpFetch(url, init = {}) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), HTTP_TIMEOUT_MS);
  try {
    return await fetch(url, { ...init, signal: ac.signal, redirect: 'manual' });
  } finally {
    clearTimeout(timer);
  }
}

/* ---------------------------------------------------------------- checks -- */

function pageCheck(path) {
  return {
    name: `page ${path || '/'}`,
    async run() {
      const res = await httpFetch(`${SITE}${path}`);
      if (res.status !== 200) {
        throw new Error(`expected 200, got ${res.status}`);
      }
      return `200 OK`;
    },
  };
}

const checkContactEndpoint = {
  name: 'enquiry endpoint rejects an empty body',
  async run() {
    // An empty body must be rejected with 400. This proves the function is
    // deployed and reachable without putting a fake enquiry in the inbox.
    const res = await httpFetch(API, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: SITE },
      body: '{}',
    });
    if (res.status !== 400) {
      throw new Error(`expected 400, got ${res.status}`);
    }
    const body = await res.json().catch(() => ({}));
    const expected = 'Name, email, and message are required.';
    if (body.error !== expected) {
      throw new Error(`expected error ${JSON.stringify(expected)}, got ${JSON.stringify(body.error)}`);
    }
    return '400 with the expected validation message';
  },
};

const checkCorsPreflight = {
  name: 'CORS preflight from the site origin',
  async run() {
    // The hop that silently breaks when the Netlify origin allow-list is edited.
    const res = await httpFetch(API, {
      method: 'OPTIONS',
      headers: {
        Origin: SITE,
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type',
      },
    });
    if (res.status !== 204) {
      throw new Error(`expected 204, got ${res.status}`);
    }
    const allow = res.headers.get('access-control-allow-origin');
    if (allow !== SITE) {
      throw new Error(`Access-Control-Allow-Origin was ${JSON.stringify(allow)}, expected ${SITE}`);
    }
    return `204, origin echoed`;
  },
};

const checkTlsExpiry = {
  name: 'TLS certificate validity window',
  run() {
    return new Promise((resolve, reject) => {
      const socket = tls.connect(
        {
          host: APEX,
          port: 443,
          servername: APEX,
          rejectUnauthorized: true, // strict: a bad chain fails the check
          timeout: HTTP_TIMEOUT_MS,
        },
        () => {
          const cert = socket.getPeerCertificate();
          socket.end();
          if (!cert || !cert.valid_to) {
            reject(new Error('no certificate presented'));
            return;
          }
          const days = Math.floor((new Date(cert.valid_to) - Date.now()) / 86400000);
          if (days < TLS_MIN_DAYS) {
            reject(new Error(`only ${days} day(s) remaining (expires ${cert.valid_to}); renewal may have failed`));
            return;
          }
          resolve(`${days} day(s) remaining (expires ${cert.valid_to})`);
        },
      );
      socket.on('timeout', () => {
        socket.destroy();
        reject(new Error('TLS handshake timed out'));
      });
      socket.on('error', (err) =>
        reject(new Error(`TLS handshake failed: ${describeError(err)}`)),
      );
    });
  },
};

const checkApexDns = {
  name: 'apex DNS still points at GitHub Pages',
  async run() {
    const got = (await dns.resolve4(APEX)).sort();
    const want = [...PAGES_IPS].sort();
    if (got.length !== want.length || got.some((ip, i) => ip !== want[i])) {
      throw new Error(`apex A records are ${got.join(', ') || '(none)'}; expected ${want.join(', ')}`);
    }
    return `all four Pages addresses present`;
  },
};

/**
 * The check that would have caught the 15 Nov failure on day one instead of
 * day fourteen: Resend's DNS records silently disappearing.
 */
const checkResendDns = {
  name: 'Resend DNS records present',
  async run() {
    const problems = [];

    const dkim = await dns
      .resolveTxt(`resend._domainkey.${APEX}`)
      .then((rs) => rs.map((chunks) => chunks.join('')))
      .catch((err) => {
        problems.push(`resend._domainkey TXT missing (${err.code || err.message})`);
        return [];
      });
    if (dkim.length && !dkim.some((v) => v.includes('p='))) {
      problems.push('resend._domainkey TXT present but carries no public key');
    }

    const spf = await dns
      .resolveTxt(`send.${APEX}`)
      .then((rs) => rs.map((chunks) => chunks.join('')))
      .catch((err) => {
        problems.push(`send TXT missing (${err.code || err.message})`);
        return [];
      });
    if (spf.length && !spf.some((v) => v.includes('v=spf1') && v.includes('amazonses.com'))) {
      problems.push(`send TXT present but is not the Resend SPF record: ${spf.join(' | ')}`);
    }

    const mx = await dns.resolveMx(`send.${APEX}`).catch((err) => {
      problems.push(`send MX missing (${err.code || err.message})`);
      return [];
    });
    if (mx.length && !mx.some((r) => r.exchange.includes('amazonses.com'))) {
      problems.push(`send MX present but does not point at Amazon SES: ${mx.map((r) => r.exchange).join(', ')}`);
    }

    if (problems.length) throw new Error(problems.join('; '));
    return 'DKIM, SPF and MX all present';
  },
};

/** Returned by a check that could not run and must not be treated as a failure. */
const SKIP = Symbol('skip');

/**
 * Reading domain status needs a Resend key with `full_access`; a
 * `sending_access` key can only send email. We deliberately do not put a
 * full-access key in a public repository, so this check is normally skipped
 * and is covered instead by the Resend DNS check above -- which is the
 * leading indicator anyway, since Resend un-verifies a domain *because* its
 * DNS records went missing.
 *
 * It stays here so it works unchanged if a suitably-scoped key ever exists.
 */
const checkResendDomainStatus = {
  name: 'Resend domain status is verified',
  async run() {
    const key = process.env.RESEND_API_KEY;
    if (!key) return SKIP;
    const res = await httpFetch('https://api.resend.com/domains', {
      headers: { Authorization: `Bearer ${key}` },
    });
    if (!res.ok) throw new Error(`Resend API returned ${res.status}`);
    const payload = await res.json();
    const domain = (payload.data || []).find((d) => d.name === APEX);
    if (!domain) throw new Error(`${APEX} is not present in the Resend account`);
    if (domain.status !== 'verified') {
      throw new Error(`domain status is ${JSON.stringify(domain.status)}, expected "verified"`);
    }
    return 'verified';
  },
};

const CHECKS = [
  pageCheck('/'),
  pageCheck('/contact-us'),
  // The Google Ads conversion URL. If it dies, conversions silently read zero.
  pageCheck('/thank-you'),
  checkContactEndpoint,
  checkCorsPreflight,
  checkTlsExpiry,
  checkApexDns,
  checkResendDns,
  ...(MODE === 'full' ? [checkResendDomainStatus] : []),
];

/* --------------------------------------------------------------- alerting -- */

const ALERT_LABEL = 'uptime-alert';
const ISSUE_TITLE = 'Monitor: iprani.com check failing';

const gh = {
  token: process.env.GITHUB_TOKEN,
  repo: process.env.GITHUB_REPOSITORY,
  async api(path, init = {}) {
    const res = await httpFetch(`https://api.github.com${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.token}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'Content-Type': 'application/json',
        ...(init.headers || {}),
      },
    });
    if (!res.ok) {
      throw new Error(`GitHub ${init.method || 'GET'} ${path} -> ${res.status} ${await res.text()}`);
    }
    return res.json();
  },
  async findOpenAlert() {
    const list = await this.api(
      `/repos/${this.repo}/issues?state=open&labels=${ALERT_LABEL}&per_page=1`,
    );
    return list[0] || null;
  },
};

async function sendAlertEmail(subject, text) {
  const key = process.env.RESEND_ALERT_API_KEY;
  if (!key) {
    console.log('[alert] no RESEND_ALERT_API_KEY set; skipping email');
    return;
  }
  const res = await httpFetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: ALERT_FROM, to: ALERT_TO, subject, text }),
  });
  if (!res.ok) {
    // Resend being broken is itself one of the failure modes, so this must be
    // loud in the job log rather than swallowed.
    console.error(`[alert] email send FAILED: ${res.status} ${await res.text()}`);
    return;
  }
  console.log(`[alert] email sent to ${ALERT_TO.join(', ')}`);
}

function runUrl() {
  const { GITHUB_SERVER_URL, GITHUB_REPOSITORY, GITHUB_RUN_ID } = process.env;
  if (!GITHUB_RUN_ID) return '(local run)';
  return `${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}`;
}

/* ------------------------------------------------------------------- main -- */

const results = [];
for (const check of CHECKS) {
  try {
    const detail = await check.run();
    if (detail === SKIP) {
      results.push({ name: check.name, state: 'SKIP', detail: 'not configured' });
    } else {
      results.push({ name: check.name, state: 'PASS', detail });
    }
  } catch (err) {
    results.push({ name: check.name, state: 'FAIL', detail: describeError(err) });
  }
}

for (const r of results) {
  console.log(`${r.state}  ${r.name} -- ${r.detail}`);
}

// A skipped check is neither green nor an alarm; it must never page anyone.
const failures = results.filter((r) => r.state === 'FAIL');
const summary = failures.map((f) => `- ${f.name}: ${f.detail}`).join('\n');

if (!gh.token || !gh.repo) {
  console.log('\n[alert] no GitHub credentials; state tracking and alerting skipped');
  process.exit(failures.length ? 1 : 0);
}

const open = await gh.findOpenAlert();

if (failures.length && !open) {
  // Transition into failure: this is the one moment we email.
  const body = [
    `${failures.length} check(s) failing as of ${new Date().toISOString()}.`,
    '',
    summary,
    '',
    `Run: ${runUrl()}`,
    '',
    "_This issue is the monitor's de-duplication state. It closes automatically when every check passes again._",
  ].join('\n');
  const issue = await gh.api(`/repos/${gh.repo}/issues`, {
    method: 'POST',
    body: JSON.stringify({ title: ISSUE_TITLE, body, labels: [ALERT_LABEL] }),
  });
  console.log(`[alert] opened issue #${issue.number}`);
  await sendAlertEmail(
    `[iprani.com] ${failures.length} monitoring check(s) FAILING`,
    `${summary}\n\nIssue: ${issue.html_url}\nRun: ${runUrl()}`,
  );
} else if (failures.length && open) {
  // Already alerted. Only speak again if *which* checks fail has changed, so a
  // sustained outage does not post every ten minutes.
  const marker = failures.map((f) => f.name).sort().join('|');
  const seen = (open.body || '').includes(`<!-- failing:${marker} -->`);
  if (seen) {
    console.log(`[alert] issue #${open.number} already open for the same checks; staying quiet`);
  } else {
    await gh.api(`/repos/${gh.repo}/issues/${open.number}`, {
      method: 'PATCH',
      body: JSON.stringify({
        body: `${open.body}\n\n<!-- failing:${marker} -->`,
      }),
    });
    await gh.api(`/repos/${gh.repo}/issues/${open.number}/comments`, {
      method: 'POST',
      body: JSON.stringify({
        body: `The set of failing checks changed at ${new Date().toISOString()}:\n\n${summary}\n\nRun: ${runUrl()}`,
      }),
    });
    console.log(`[alert] updated issue #${open.number} (failing set changed)`);
  }
} else if (!failures.length && open) {
  // Recovery: comment, close, and email once.
  await gh.api(`/repos/${gh.repo}/issues/${open.number}/comments`, {
    method: 'POST',
    body: JSON.stringify({
      body: `All checks passing again as of ${new Date().toISOString()}. Closing.\n\nRun: ${runUrl()}`,
    }),
  });
  await gh.api(`/repos/${gh.repo}/issues/${open.number}`, {
    method: 'PATCH',
    body: JSON.stringify({ state: 'closed' }),
  });
  console.log(`[alert] closed issue #${open.number}`);
  await sendAlertEmail(
    '[iprani.com] monitoring checks RECOVERED',
    `All ${results.filter((r) => r.state === 'PASS').length} active checks are passing again.\n\nRun: ${runUrl()}`,
  );
} else {
  console.log('\nAll checks passing; nothing to alert.');
}

process.exit(failures.length ? 1 : 0);
