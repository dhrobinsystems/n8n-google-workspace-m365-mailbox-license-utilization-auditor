#!/usr/bin/env node
'use strict';

/*
 * Hygiene and schema check for workflow.json.
 *
 * Fails when the workflow contains hardcoded secrets, email addresses, webhook URLs, credential
 * blocks, instance metadata, unknown environment variables, invalid connections, unreachable
 * nodes, or Code nodes that do not parse. Also confirms the file matches scripts/build-workflow.js.
 *
 *   node scripts/validate-workflow.js [path/to/workflow.json]
 */

const fs = require('fs');
const path = require('path');
const aud = require('../lib/auditor');

const ROOT = path.join(__dirname, '..');

// Credentials that must be referenced through environment variables only.
const CREDENTIAL_ENV_VARS = [
  'GOOGLE_SERVICE_ACCOUNT_JSON_B64',
  'M365_TENANT_ID',
  'M365_CLIENT_ID',
  'M365_CLIENT_SECRET',
  'SMARTLEAD_API_KEY',
  'INSTANTLY_API_KEY',
  'SLACK_WEBHOOK_URL'
];

const ALLOWED_HOSTS = new Set([
  'oauth2.googleapis.com',
  'admin.googleapis.com',
  'www.googleapis.com',
  'login.microsoftonline.com',
  'graph.microsoft.com',
  'server.smartlead.ai',
  'api.instantly.ai'
]);

const ALLOWED_NODE_TYPES = new Set([
  'n8n-nodes-base.scheduleTrigger',
  'n8n-nodes-base.manualTrigger',
  'n8n-nodes-base.code',
  'n8n-nodes-base.if',
  'n8n-nodes-base.httpRequest',
  'n8n-nodes-base.noOp',
  'n8n-nodes-base.stickyNote'
]);

// Key names are assembled so this file itself never contains the forbidden words verbatim.
const FORBIDDEN_KEYS = ['instance' + 'Id', 'webhook' + 'Id', 'credentials'];

function walk(value, visit, trail) {
  visit(value, trail || []);
  if (Array.isArray(value)) value.forEach((v, i) => walk(v, visit, (trail || []).concat(String(i))));
  else if (value && typeof value === 'object') Object.keys(value).forEach((k) => walk(value[k], visit, (trail || []).concat(k)));
}

function validateWorkflow(wf, raw) {
  const errors = [];
  const text = raw === undefined ? JSON.stringify(wf) : raw;
  const fail = (msg) => errors.push(msg);

  if (!wf || typeof wf !== 'object' || !Array.isArray(wf.nodes) || typeof wf.connections !== 'object') {
    return ['workflow.json must contain "nodes" (array) and "connections" (object)'];
  }

  // Structure
  const names = new Set();
  const ids = new Set();
  wf.nodes.forEach((n) => {
    ['id', 'name', 'type', 'typeVersion', 'position', 'parameters'].forEach((f) => {
      if (n[f] === undefined) fail('Node ' + (n.name || '?') + ' is missing "' + f + '"');
    });
    if (names.has(n.name)) fail('Duplicate node name: ' + n.name);
    if (ids.has(n.id)) fail('Duplicate node id: ' + n.id);
    names.add(n.name);
    ids.add(n.id);
    if (!ALLOWED_NODE_TYPES.has(n.type)) fail('Unsupported node type: ' + n.type);
  });
  if (!wf.nodes.some((n) => n.type === 'n8n-nodes-base.scheduleTrigger')) fail('Missing Schedule Trigger');
  if (!wf.nodes.some((n) => n.type === 'n8n-nodes-base.manualTrigger')) fail('Missing Manual Trigger');
  if (wf.active === true) fail('Workflow must be exported with active=false');

  // Connections
  const edges = {};
  Object.keys(wf.connections).forEach((from) => {
    if (!names.has(from)) fail('Connection from unknown node: ' + from);
    ((wf.connections[from] || {}).main || []).forEach((branch) =>
      (branch || []).forEach((c) => {
        if (!names.has(c.node)) fail('Connection to unknown node: ' + c.node);
        (edges[from] = edges[from] || []).push(c.node);
      })
    );
  });
  const reachable = new Set();
  const queue = wf.nodes.filter((n) => /Trigger$/.test(n.type)).map((n) => n.name);
  queue.forEach((q) => reachable.add(q));
  while (queue.length) {
    (edges[queue.shift()] || []).forEach((next) => {
      if (!reachable.has(next)) {
        reachable.add(next);
        queue.push(next);
      }
    });
  }
  wf.nodes.forEach((n) => {
    if (n.type !== 'n8n-nodes-base.stickyNote' && !reachable.has(n.name)) fail('Node is not reachable from a trigger: ' + n.name);
  });

  // Forbidden keys and values
  walk(wf, (value, trail) => {
    const key = trail[trail.length - 1];
    if (key !== undefined && FORBIDDEN_KEYS.indexOf(key) !== -1) fail('Forbidden key "' + key + '" at ' + trail.join('.'));
  });
  if (wf.pinData && Object.keys(wf.pinData).length) fail('pinData must be empty');

  // Secrets, emails, webhook URLs, identifiers
  if (/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(text)) fail('Contains an email address');
  if (/hooks\.slack\.com/i.test(text)) fail('Contains a Slack webhook host');
  if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text)) fail('Contains a private key block');
  if (/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/.test(text)) fail('Contains a JWT');
  if (/Bearer\s+[A-Za-z0-9._~+/=-]{16,}/.test(text)) fail('Contains a bearer token');
  if (/\bsk-[A-Za-z0-9_-]{16,}/.test(text)) fail('Contains an sk- style key');
  if (/\b[A-Fa-f0-9]{32,}\b/.test(text)) fail('Contains a long hex string');
  if (/[A-Za-z0-9+/=]{100,}/.test(text)) fail('Contains a long encoded string');
  if (/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i.test(text)) fail('Contains a GUID (tenant, client, or object id)');
  (text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []).forEach((ip) => {
    if (!/^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(ip)) fail('Contains a non-documentation IP address: ' + ip);
  });
  (text.match(/https?:\/\/[^\s"'`)<>\],\\]+/gi) || []).forEach((u) => {
    const host = u.replace(/^https?:\/\//i, '').split(/[/:?#]/)[0].toLowerCase();
    if (!ALLOWED_HOSTS.has(host)) fail('References an unexpected host: ' + host);
  });
  CREDENTIAL_ENV_VARS.forEach((name) => {
    const assigned = new RegExp(name + '[\'"]?\\s*[:=]\\s*[\'"][^\'"\\s]{6,}');
    if (assigned.test(text)) fail(name + ' appears to be assigned a literal value');
    if (text.indexOf(name) === -1) fail(name + ' is never read from the environment');
  });

  // Environment variables must be known
  const known = new Set(aud.ENV_VARS);
  const used = new Set();
  wf.nodes.forEach((n) => {
    const src = JSON.stringify(n.parameters);
    (src.match(/(?:\$env|\benv|\be)\.([A-Z][A-Z0-9_]{2,})\b/g) || []).forEach((m) => used.add(m.split('.')[1]));
    (src.match(/\$env\[\\?["']([A-Z0-9_]+)\\?["']\]/g) || []).forEach((m) => used.add(m.replace(/[^A-Z0-9_]/g, '').replace(/^ENV/, '')));
  });
  used.forEach((name) => {
    if (!known.has(name)) fail('Reads an unknown environment variable: ' + name);
  });
  const slack = wf.nodes.find((n) => n.type === 'n8n-nodes-base.httpRequest');
  if (slack && !/^=\{\{\s*\$env\.SLACK_WEBHOOK_URL\s*\}\}$/.test(String(slack.parameters.url))) {
    fail('The Slack HTTP node must read its URL from $env.SLACK_WEBHOOK_URL');
  }

  // Code nodes must parse
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  wf.nodes
    .filter((n) => n.type === 'n8n-nodes-base.code')
    .forEach((n) => {
      try {
        new AsyncFunction('$env', '$input', 'require', 'Buffer', n.parameters.jsCode);
      } catch (e) {
        fail('Code node does not parse: ' + n.name + ' (' + e.message + ')');
      }
    });

  return errors;
}

function main() {
  const file = process.argv[2] ? path.resolve(process.argv[2]) : path.join(ROOT, 'workflow.json');
  const raw = fs.readFileSync(file, 'utf8');
  let wf;
  try {
    wf = JSON.parse(raw);
  } catch (e) {
    console.error('workflow.json is not valid JSON: ' + e.message);
    process.exit(1);
  }
  const errors = validateWorkflow(wf, raw);
  if (!process.argv[2]) {
    const expected = require('./build-workflow').render();
    if (expected !== raw) errors.push('workflow.json is out of date. Run: npm run build:workflow');
  }
  if (errors.length) {
    console.error('workflow.json failed validation:');
    errors.forEach((e) => console.error('  - ' + e));
    process.exit(1);
  }
  console.log('workflow.json OK: ' + wf.nodes.length + ' nodes, no secrets, emails, webhook URLs, or credential blocks.');
}

if (require.main === module) main();

module.exports = { validateWorkflow, CREDENTIAL_ENV_VARS, ALLOWED_HOSTS };
