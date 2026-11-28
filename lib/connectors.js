'use strict';

/*
 * Read-only API connectors: Google Admin SDK Directory, Microsoft Graph, Smartlead, Instantly.
 *
 * Every call is a GET, except the two OAuth token requests (POST) that are required to read.
 * Nothing here can suspend, delete, or change a user, license, or mailbox.
 *
 * HTTP is injected as request({ method, url, headers, form, body }) -> { status, headers, body }
 * so the same code runs in Node (fetch), in n8n (helpers.httpRequest), and in tests (fake servers).
 *
 * Fail closed: a provider that is configured but fails, or that returns no data, stops the audit.
 * Partial data would otherwise be reported as unused seats or orphaned mailboxes.
 */

const aud = require('./auditor');

const GOOGLE_SCOPE = 'https://www.googleapis.com/auth/admin.directory.user.readonly';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const GOOGLE_USERS_URL = 'https://admin.googleapis.com/admin/directory/v1/users';
const GRAPH_ORIGIN = 'https://graph.microsoft.com';
const GRAPH_USER_FIELDS = 'id,displayName,userPrincipalName,mail,proxyAddresses,accountEnabled,assignedLicenses,userType';
const SMARTLEAD_ORIGIN = 'https://server.smartlead.ai';
const INSTANTLY_ORIGIN = 'https://api.instantly.ai';
const MAX_PAGES = 200;

class ConnectorError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ConnectorError';
  }
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function base64url(input) {
  return Buffer.from(input).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function queryString(params) {
  return Object.keys(params)
    .filter((k) => params[k] !== undefined && params[k] !== '')
    .map((k) => encodeURIComponent(k) + '=' + encodeURIComponent(params[k]))
    .join('&');
}

// ---------------------------------------------------------------------------
// HTTP with retry
// ---------------------------------------------------------------------------

function errorDetail(body, secrets) {
  if (!body || typeof body !== 'object') return '';
  const e = body.error;
  let msg = '';
  if (typeof e === 'string') msg = e + (body.error_description ? ': ' + body.error_description : '');
  else if (e && typeof e.message === 'string') msg = e.message;
  else if (typeof body.message === 'string') msg = body.message;
  return msg ? ': ' + aud.redact(msg, secrets).slice(0, 200) : '';
}

async function send(ctx, label, req) {
  const maxRetries = ctx.maxRetries === undefined ? 3 : ctx.maxRetries;
  const sleep = ctx.sleep || defaultSleep;
  for (let attempt = 0; ; attempt++) {
    let res;
    try {
      res = await ctx.request(req);
    } catch (e) {
      if (attempt >= maxRetries) throw new ConnectorError(label + ' request failed: ' + aud.redact(e, ctx.secrets).slice(0, 200));
      await sleep(Math.min(8000, 500 * Math.pow(2, attempt)));
      continue;
    }
    if (res.status >= 200 && res.status < 300) return res.body === undefined || res.body === null ? {} : res.body;
    if ((res.status === 429 || res.status >= 500) && attempt < maxRetries) {
      const header = res.headers && res.headers['retry-after'];
      const seconds = header === undefined ? NaN : Number(header);
      await sleep(Number.isFinite(seconds) ? Math.min(30000, Math.max(0, seconds * 1000)) : Math.min(8000, 500 * Math.pow(2, attempt)));
      continue;
    }
    const hint = res.status === 401 || res.status === 403 ? ' (check credentials and read-only scopes)' : '';
    throw new ConnectorError(label + ' request failed with status ' + res.status + hint + errorDetail(res.body, ctx.secrets));
  }
}

// ---------------------------------------------------------------------------
// Google Workspace
// ---------------------------------------------------------------------------

function parseServiceAccount(b64) {
  let sa;
  try {
    sa = JSON.parse(Buffer.from(String(b64), 'base64').toString('utf8'));
  } catch (e) {
    throw new ConnectorError('GOOGLE_SERVICE_ACCOUNT_JSON_B64 is not base64 encoded JSON');
  }
  if (!sa || typeof sa.client_email !== 'string' || typeof sa.private_key !== 'string') {
    throw new ConnectorError('GOOGLE_SERVICE_ACCOUNT_JSON_B64 needs client_email and private_key fields');
  }
  return sa;
}

// Signs the OAuth JWT assertion (RS256) for domain-wide delegation with the read-only scope.
function buildGoogleAssertion(sa, subject, nowSec) {
  const crypto = require('crypto');
  const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claims = base64url(
    JSON.stringify({ iss: sa.client_email, sub: subject, scope: GOOGLE_SCOPE, aud: GOOGLE_TOKEN_URL, iat: nowSec, exp: nowSec + 3600 })
  );
  const signature = crypto.createSign('RSA-SHA256').update(header + '.' + claims).sign(sa.private_key);
  return header + '.' + claims + '.' + base64url(signature);
}

async function fetchGoogleUsers(opts) {
  const env = opts.env;
  const sa = parseServiceAccount(aud.envValue(env, 'GOOGLE_SERVICE_ACCOUNT_JSON_B64'));
  const subject = aud.envValue(env, 'GOOGLE_ADMIN_SUBJECT');
  if (!subject) throw new ConnectorError('GOOGLE_ADMIN_SUBJECT (the admin address to impersonate) is required');
  const ctx = { request: opts.request, sleep: opts.sleep, secrets: [sa.private_key, aud.envValue(env, 'GOOGLE_SERVICE_ACCOUNT_JSON_B64')] };
  const nowSec = Math.floor((opts.now ? opts.now() : Date.now()) / 1000);

  const token = await send(ctx, 'Google token', {
    method: 'POST',
    url: GOOGLE_TOKEN_URL,
    headers: { Accept: 'application/json' },
    form: { grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: buildGoogleAssertion(sa, subject, nowSec) }
  });
  if (!token.access_token) throw new ConnectorError('Google token response had no access_token');
  ctx.secrets.push(token.access_token);

  const customer = aud.envValue(env, 'GOOGLE_CUSTOMER_ID') || 'my_customer';
  const users = [];
  let pageToken = '';
  for (let page = 0; page < MAX_PAGES; page++) {
    const url = GOOGLE_USERS_URL + '?' + queryString({ customer: customer, maxResults: '500', orderBy: 'email', pageToken: pageToken });
    const body = await send(ctx, 'Google users', {
      method: 'GET',
      url: url,
      headers: { Authorization: 'Bearer ' + token.access_token, Accept: 'application/json' }
    });
    (body.users || []).forEach((u) => users.push(u));
    pageToken = body.nextPageToken || '';
    if (!pageToken) break;
  }
  if (!users.length) throw new ConnectorError('Google Workspace returned zero users, refusing to audit with empty directory data');
  return users;
}

// ---------------------------------------------------------------------------
// Microsoft 365
// ---------------------------------------------------------------------------

async function fetchM365Users(opts) {
  const env = opts.env;
  const tenant = aud.envValue(env, 'M365_TENANT_ID');
  const clientId = aud.envValue(env, 'M365_CLIENT_ID');
  const clientSecret = aud.envValue(env, 'M365_CLIENT_SECRET');
  if (!/^[A-Za-z0-9.-]{3,100}$/.test(tenant)) throw new ConnectorError('M365_TENANT_ID must be a tenant GUID or domain name');
  if (!clientId || !clientSecret) throw new ConnectorError('M365_CLIENT_ID and M365_CLIENT_SECRET are required');
  const ctx = { request: opts.request, sleep: opts.sleep, secrets: [clientSecret] };

  const token = await send(ctx, 'Microsoft token', {
    method: 'POST',
    url: 'https://login.microsoftonline.com/' + tenant + '/oauth2/v2.0/token',
    headers: { Accept: 'application/json' },
    form: { grant_type: 'client_credentials', client_id: clientId, client_secret: clientSecret, scope: GRAPH_ORIGIN + '/.default' }
  });
  if (!token.access_token) throw new ConnectorError('Microsoft token response had no access_token');
  ctx.secrets.push(token.access_token);

  const users = [];
  let url = GRAPH_ORIGIN + '/v1.0/users?$select=' + GRAPH_USER_FIELDS + '&$top=999';
  for (let page = 0; page < MAX_PAGES && url; page++) {
    const body = await send(ctx, 'Microsoft Graph users', {
      method: 'GET',
      url: url,
      headers: { Authorization: 'Bearer ' + token.access_token, Accept: 'application/json' }
    });
    (body.value || []).forEach((u) => users.push(u));
    url = body['@odata.nextLink'] || '';
    if (url && url.indexOf(GRAPH_ORIGIN + '/') !== 0) throw new ConnectorError('Microsoft Graph returned an unexpected nextLink host');
  }
  if (!users.length) throw new ConnectorError('Microsoft 365 returned zero users, refusing to audit with empty directory data');
  return users;
}

// ---------------------------------------------------------------------------
// Sequencers
// ---------------------------------------------------------------------------

async function fetchSmartleadMailboxes(opts) {
  const key = aud.envValue(opts.env, 'SMARTLEAD_API_KEY');
  if (!key) throw new ConnectorError('SMARTLEAD_API_KEY is required');
  const ctx = { request: opts.request, sleep: opts.sleep, secrets: [key] };
  const limit = 100;
  const all = [];
  for (let page = 0, offset = 0; page < MAX_PAGES; page++, offset += limit) {
    const body = await send(ctx, 'Smartlead mailboxes', {
      method: 'GET',
      url: SMARTLEAD_ORIGIN + '/api/v1/email-accounts/?' + queryString({ api_key: key, offset: String(offset), limit: String(limit) }),
      headers: { Accept: 'application/json' }
    });
    const items = Array.isArray(body) ? body : Array.isArray(body.data) ? body.data : [];
    items.forEach((m) => all.push(m));
    if (items.length < limit) break;
  }
  return all;
}

async function fetchInstantlyMailboxes(opts) {
  const key = aud.envValue(opts.env, 'INSTANTLY_API_KEY');
  if (!key) throw new ConnectorError('INSTANTLY_API_KEY is required');
  const ctx = { request: opts.request, sleep: opts.sleep, secrets: [key] };
  const all = [];
  let cursor = '';
  for (let page = 0; page < MAX_PAGES; page++) {
    const body = await send(ctx, 'Instantly mailboxes', {
      method: 'GET',
      url: INSTANTLY_ORIGIN + '/api/v2/accounts?' + queryString({ limit: '100', starting_after: cursor }),
      headers: { Authorization: 'Bearer ' + key, Accept: 'application/json' }
    });
    (body.items || []).forEach((m) => all.push(m));
    cursor = body.next_starting_after || '';
    if (!cursor) break;
  }
  return all;
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

function configuredProviders(env) {
  return {
    google: Boolean(aud.envValue(env, 'GOOGLE_SERVICE_ACCOUNT_JSON_B64')),
    m365: Boolean(aud.envValue(env, 'M365_TENANT_ID') && aud.envValue(env, 'M365_CLIENT_ID') && aud.envValue(env, 'M365_CLIENT_SECRET')),
    smartlead: Boolean(aud.envValue(env, 'SMARTLEAD_API_KEY')),
    instantly: Boolean(aud.envValue(env, 'INSTANTLY_API_KEY'))
  };
}

// At least one directory and one sequencer must be configured for a live audit.
function assertConfigured(env) {
  const c = configuredProviders(env);
  if (!c.google && !c.m365) {
    throw new ConnectorError('Configure at least one directory: Google Workspace or Microsoft 365 credentials');
  }
  if (!c.smartlead && !c.instantly) {
    throw new ConnectorError('Configure at least one sequencer: SMARTLEAD_API_KEY or INSTANTLY_API_KEY');
  }
  return c;
}

// Refuses to continue when the sequencers returned nothing, which would flag every seat as unused.
function assertHasMailboxes(inputs) {
  const total = (inputs.smartlead || []).length + (inputs.instantly || []).length;
  if (!total) throw new ConnectorError('The configured sequencers returned zero mailboxes, refusing to report every seat as unused');
}

/*
 * Fetches every provider whose credentials are configured. Providers without credentials are
 * skipped (and listed in `skipped`).
 */
async function fetchAll(opts) {
  const configured = assertConfigured(opts.env);
  const common = { env: opts.env, request: opts.request, sleep: opts.sleep, now: opts.now };
  const out = { google: null, m365: null, smartlead: null, instantly: null, source: 'live', skipped: [] };
  const jobs = [
    ['google', fetchGoogleUsers],
    ['m365', fetchM365Users],
    ['smartlead', fetchSmartleadMailboxes],
    ['instantly', fetchInstantlyMailboxes]
  ];
  for (const job of jobs) {
    if (configured[job[0]]) out[job[0]] = await job[1](common);
    else out.skipped.push(job[0]);
  }
  assertHasMailboxes(out);
  return out;
}

// ---------------------------------------------------------------------------
// Request adapters
// ---------------------------------------------------------------------------

function parseMaybeJson(value) {
  if (typeof value !== 'string') return value;
  try {
    return value ? JSON.parse(value) : null;
  } catch (e) {
    return null;
  }
}

// n8n: httpRequest is this.helpers.httpRequest
function createN8nRequest(httpRequest) {
  return async function request(req) {
    const opts = {
      method: req.method,
      url: req.url,
      headers: Object.assign({}, req.headers),
      returnFullResponse: true,
      ignoreHttpStatusCodes: true,
      json: false,
      timeout: 30000
    };
    if (req.form) {
      opts.headers['Content-Type'] = 'application/x-www-form-urlencoded';
      opts.body = queryString(req.form);
    }
    const res = await httpRequest(opts);
    return { status: res.statusCode, headers: res.headers || {}, body: parseMaybeJson(res.body) };
  };
}

// Node 20+: global fetch
function createFetchRequest(options) {
  const opts = options || {};
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  return async function request(req) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), opts.timeoutMs || 30000);
    try {
      const headers = Object.assign({}, req.headers);
      let body;
      if (req.form) {
        headers['Content-Type'] = 'application/x-www-form-urlencoded';
        body = queryString(req.form);
      }
      const res = await fetchImpl(req.url, { method: req.method, headers: headers, body: body, signal: controller.signal });
      const text = await res.text();
      const outHeaders = {};
      res.headers.forEach((v, k) => {
        outHeaders[k.toLowerCase()] = v;
      });
      return { status: res.status, headers: outHeaders, body: parseMaybeJson(text) };
    } finally {
      clearTimeout(timer);
    }
  };
}

module.exports = {
  GOOGLE_SCOPE,
  ConnectorError,
  parseServiceAccount,
  buildGoogleAssertion,
  fetchGoogleUsers,
  fetchM365Users,
  fetchSmartleadMailboxes,
  fetchInstantlyMailboxes,
  configuredProviders,
  assertConfigured,
  assertHasMailboxes,
  fetchAll,
  createN8nRequest,
  createFetchRequest
};
