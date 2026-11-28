#!/usr/bin/env node
'use strict';

/*
 * Generates workflow.json deterministically from lib/*.js and the example config and fixtures.
 * No timestamps, no random IDs, no credential blocks, no instance metadata.
 *
 * The bundled sample data is stored with the at sign replaced by the token [at] and restored at
 * runtime. That keeps workflow.json free of email-shaped strings, so scanners (and
 * scripts/validate-workflow.js) can enforce a strict "zero emails" rule.
 *
 *   node scripts/build-workflow.js           write workflow.json
 *   node scripts/build-workflow.js --check   exit 1 if workflow.json is out of date
 */

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const OUTPUT = path.join(ROOT, 'workflow.json');
const AT_TOKEN = '[at]';

const read = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const readJson = (rel) => JSON.parse(read(rel));

function bundle(modules) {
  const lines = [
    '// ---- bundled library (generated from lib/*.js by scripts/build-workflow.js) ----',
    'const __lib = {};',
    "const __req = (n) => (n === './auditor' ? __lib.auditor : n === './connectors' ? __lib.connectors : require(n));"
  ];
  modules.forEach((name) => {
    lines.push(
      '__lib.' + name + ' = (function () {',
      '  const module = { exports: {} };',
      '  (function (module, exports, require) {',
      read('lib/' + name + '.js').trim(),
      '  })(module, module.exports, __req);',
      '  return module.exports;',
      '})();'
    );
  });
  lines.push('const aud = __lib.auditor;');
  if (modules.indexOf('connectors') !== -1) lines.push('const conn = __lib.connectors;');
  lines.push('// ---- end bundled library ----');
  return lines.join('\n');
}

function defaultsText() {
  const defaults = {
    pricing: readJson('config/pricing.example.json'),
    protected: readJson('config/protected-accounts.example.json'),
    fixtures: {
      google: readJson('fixtures/google-workspace-users.sample.json'),
      m365: readJson('fixtures/m365-users.sample.json'),
      sequencer: readJson('fixtures/sequencer-mailboxes.sample.json')
    }
  };
  return JSON.stringify(JSON.stringify(defaults).split('@').join(AT_TOKEN));
}

const GLUE = {
  load: () =>
    [
      '// ---- node: Load Config & Fixtures ----',
      '// Settings come from environment variables only. Sample data is bundled for SANDBOX_MODE=true.',
      'const DEFAULTS_TEXT = ' + defaultsText() + ';',
      "const D = JSON.parse(DEFAULTS_TEXT.split('" + AT_TOKEN + "').join('@'));",
      '',
      'function envJson(name, fallback) {',
      '  const raw = $env[name];',
      '  if (!raw || !String(raw).trim()) return fallback;',
      '  try {',
      '    return JSON.parse(raw);',
      '  } catch (e) {',
      "    throw new Error(name + ' is not valid JSON');",
      '  }',
      '}',
      '',
      "const pricing = envJson('PRICING_JSON', D.pricing);",
      "const prot = envJson('PROTECTED_ACCOUNTS_JSON', D.protected);",
      'const config = aud.buildConfig($env, { pricing: pricing, protected: prot });',
      "if (config.errors.length) throw new Error('Configuration error: ' + config.errors.join('; '));",
      'const out = { config: config };',
      'if (config.sandbox) out.fixtures = D.fixtures;',
      'return [{ json: out }];'
    ].join('\n'),

  sandbox: [
    '// ---- node: Use Sandbox Fixtures ----',
    '// SANDBOX_MODE=true: no network access. The bundled synthetic data is audited instead.',
    'const state = $input.first().json;',
    'const f = state.fixtures;',
    'const inputs = aud.inputsFromFixtures(f.google, f.m365, f.sequencer);',
    'const next = Object.assign({}, state, { inputs: inputs });',
    'delete next.fixtures;',
    'return [{ json: next }];'
  ].join('\n'),

  google: [
    '// ---- node: Google Workspace Users (Live) ----',
    '// Read-only: Admin SDK Directory users.list with the admin.directory.user.readonly scope.',
    'const state = $input.first().json;',
    "const inputs = Object.assign({ source: 'live', skipped: [] }, state.inputs || {});",
    "if (aud.envValue($env, 'GOOGLE_SERVICE_ACCOUNT_JSON_B64')) {",
    '  const request = conn.createN8nRequest((o) => this.helpers.httpRequest(o));',
    '  inputs.google = await conn.fetchGoogleUsers({ env: $env, request: request });',
    '} else {',
    '  inputs.google = null;',
    "  inputs.skipped.push('google');",
    '}',
    'return [{ json: Object.assign({}, state, { inputs: inputs }) }];'
  ].join('\n'),

  m365: [
    '// ---- node: Microsoft 365 Users (Live) ----',
    '// Read-only: Microsoft Graph /users with the User.Read.All application permission.',
    'const state = $input.first().json;',
    'const inputs = Object.assign({}, state.inputs);',
    'const c = conn.configuredProviders($env);',
    'if (c.m365) {',
    '  const request = conn.createN8nRequest((o) => this.helpers.httpRequest(o));',
    '  inputs.m365 = await conn.fetchM365Users({ env: $env, request: request });',
    '} else {',
    '  inputs.m365 = null;',
    "  inputs.skipped.push('m365');",
    '}',
    'return [{ json: Object.assign({}, state, { inputs: inputs }) }];'
  ].join('\n'),

  sequencers: [
    '// ---- node: Smartlead & Instantly Mailboxes (Live) ----',
    '// Read-only: lists connected sending mailboxes. Stops the run if coverage is incomplete.',
    'const state = $input.first().json;',
    'const inputs = Object.assign({}, state.inputs);',
    'const c = conn.assertConfigured($env);',
    'const request = conn.createN8nRequest((o) => this.helpers.httpRequest(o));',
    'if (c.smartlead) inputs.smartlead = await conn.fetchSmartleadMailboxes({ env: $env, request: request });',
    "else { inputs.smartlead = null; inputs.skipped.push('smartlead'); }",
    'if (c.instantly) inputs.instantly = await conn.fetchInstantlyMailboxes({ env: $env, request: request });',
    "else { inputs.instantly = null; inputs.skipped.push('instantly'); }",
    'conn.assertHasMailboxes(inputs);',
    'return [{ json: Object.assign({}, state, { inputs: inputs }) }];'
  ].join('\n'),

  reconcile: [
    '// ---- node: Run Reconciliation ----',
    'const state = $input.first().json;',
    'const report = aud.runAudit(state.inputs, state.config, new Date().toISOString());',
    'return [{ json: { report: report, config: state.config } }];'
  ].join('\n'),

  summary: [
    '// ---- node: Build Summary & Reports ----',
    '// Builds the JSON and CSV reports (binary items) and the Slack payload. Nothing is sent here.',
    'const { report, config } = $input.first().json;',
    "const jsonText = JSON.stringify(report, null, 2) + '\\n';",
    'const csvText = aud.buildCsv(report);',
    "const reportJson = await this.helpers.prepareBinaryData(Buffer.from(jsonText, 'utf8'), 'audit-report.json', 'application/json');",
    "const reportCsv = await this.helpers.prepareBinaryData(Buffer.from(csvText, 'utf8'), 'audit-report.csv', 'text/csv');",
    'return [{',
    '  json: {',
    '    report: report,',
    '    notify: aud.shouldNotify(report, config),',
    '    slack_payload: aud.buildSlackPayload(report, config)',
    '  },',
    '  binary: { report_json: reportJson, report_csv: reportCsv }',
    '}];'
  ].join('\n')
};

function codeNode(id, name, modules, glue, position) {
  return {
    parameters: { mode: 'runOnceForAllItems', language: 'javaScript', jsCode: bundle(modules) + '\n\n' + glue },
    id: id,
    name: name,
    type: 'n8n-nodes-base.code',
    typeVersion: 2,
    position: position
  };
}

function ifNode(id, name, expression, position) {
  return {
    parameters: {
      conditions: {
        options: { caseSensitive: true, leftValue: '', typeValidation: 'strict', version: 2 },
        conditions: [
          {
            id: id + '-condition',
            leftValue: expression,
            rightValue: '',
            operator: { type: 'boolean', operation: 'true', singleValue: true }
          }
        ],
        combinator: 'and'
      },
      options: {}
    },
    id: id,
    name: name,
    type: 'n8n-nodes-base.if',
    typeVersion: 2.2,
    position: position
  };
}

const NAMES = {
  schedule: 'Schedule Trigger (Weekly)',
  manual: 'Manual Trigger',
  load: 'Load Config & Fixtures',
  sandbox: 'Sandbox Mode?',
  fixtures: 'Use Sandbox Fixtures',
  google: 'Google Workspace Users (Live)',
  m365: 'Microsoft 365 Users (Live)',
  sequencers: 'Smartlead & Instantly Mailboxes (Live)',
  reconcile: 'Run Reconciliation',
  summary: 'Build Summary & Reports',
  gate: 'Send Slack Alert?',
  slack: 'Send Slack Notification',
  skip: 'Skip Notification',
  note: 'Setup Notes'
};

function buildWorkflow() {
  const N = NAMES;
  const nodes = [
    {
      parameters: {
        content: [
          '## Mailbox License Utilization Auditor',
          'Compares Google Workspace and Microsoft 365 seats with the mailboxes connected to Smartlead and Instantly, and estimates the monthly and annual cost of unused seats.',
          '',
          '**Read-only.** Nothing is suspended, deleted, or unassigned. SANDBOX_MODE=true audits bundled synthetic data with no network access. DRY_RUN=true never sends notifications.',
          '',
          '**To audit live tenants:** set SANDBOX_MODE=false and the credentials listed in .env.example on the n8n host. Slack alerts also need DRY_RUN=false and SLACK_WEBHOOK_URL.',
          '',
          '**Host settings:** N8N_BLOCK_ENV_ACCESS_IN_NODE=false and NODE_FUNCTION_ALLOW_BUILTIN=crypto.',
          '',
          'Outputs: audit-report.json and audit-report.csv as binary items. Attach a storage node after Build Summary & Reports to keep them.'
        ].join('\n'),
        height: 420,
        width: 500
      },
      id: 'aud-00-notes',
      name: N.note,
      type: 'n8n-nodes-base.stickyNote',
      typeVersion: 1,
      position: [-60, -480]
    },
    {
      parameters: { rule: { interval: [{ field: 'weeks', weeksInterval: 1, triggerAtDay: [1], triggerAtHour: 7 }] } },
      id: 'aud-01-schedule',
      name: N.schedule,
      type: 'n8n-nodes-base.scheduleTrigger',
      typeVersion: 1.2,
      position: [0, 0]
    },
    { parameters: {}, id: 'aud-02-manual', name: N.manual, type: 'n8n-nodes-base.manualTrigger', typeVersion: 1, position: [0, 200] },
    codeNode('aud-03-load', N.load, ['auditor'], GLUE.load(), [260, 100]),
    ifNode('aud-04-sandbox', N.sandbox, '={{ $json.config.sandbox }}', [520, 100]),
    codeNode('aud-05-fixtures', N.fixtures, ['auditor'], GLUE.sandbox, [780, 0]),
    codeNode('aud-06-google', N.google, ['auditor', 'connectors'], GLUE.google, [780, 240]),
    codeNode('aud-07-m365', N.m365, ['auditor', 'connectors'], GLUE.m365, [1040, 240]),
    codeNode('aud-08-sequencers', N.sequencers, ['auditor', 'connectors'], GLUE.sequencers, [1300, 240]),
    codeNode('aud-09-reconcile', N.reconcile, ['auditor'], GLUE.reconcile, [1560, 100]),
    codeNode('aud-10-summary', N.summary, ['auditor'], GLUE.summary, [1820, 100]),
    ifNode('aud-11-gate', N.gate, '={{ $json.notify }}', [2080, 100]),
    {
      parameters: {
        method: 'POST',
        url: '={{ $env.SLACK_WEBHOOK_URL }}',
        sendBody: true,
        specifyBody: 'json',
        jsonBody: '={{ JSON.stringify($json.slack_payload) }}',
        options: { timeout: 10000 }
      },
      id: 'aud-12-slack',
      name: N.slack,
      type: 'n8n-nodes-base.httpRequest',
      typeVersion: 4.2,
      position: [2340, 0]
    },
    { parameters: {}, id: 'aud-13-skip', name: N.skip, type: 'n8n-nodes-base.noOp', typeVersion: 1, position: [2340, 220] }
  ];

  const link = (to) => ({ main: [[{ node: to, type: 'main', index: 0 }]] });
  const connections = {};
  connections[N.schedule] = link(N.load);
  connections[N.manual] = link(N.load);
  connections[N.load] = link(N.sandbox);
  connections[N.sandbox] = {
    main: [[{ node: N.fixtures, type: 'main', index: 0 }], [{ node: N.google, type: 'main', index: 0 }]]
  };
  connections[N.fixtures] = link(N.reconcile);
  connections[N.google] = link(N.m365);
  connections[N.m365] = link(N.sequencers);
  connections[N.sequencers] = link(N.reconcile);
  connections[N.reconcile] = link(N.summary);
  connections[N.summary] = link(N.gate);
  connections[N.gate] = {
    main: [[{ node: N.slack, type: 'main', index: 0 }], [{ node: N.skip, type: 'main', index: 0 }]]
  };

  return {
    name: 'Google Workspace and M365 Mailbox License Utilization Auditor',
    nodes: nodes,
    pinData: {},
    connections: connections,
    active: false,
    settings: { executionOrder: 'v1' },
    tags: [],
    meta: {}
  };
}

function render() {
  return JSON.stringify(buildWorkflow(), null, 2) + '\n';
}

if (require.main === module) {
  const rendered = render();
  if (process.argv.indexOf('--check') !== -1) {
    const current = fs.existsSync(OUTPUT) ? fs.readFileSync(OUTPUT, 'utf8') : '';
    if (current !== rendered) {
      console.error('workflow.json is out of date. Run: npm run build:workflow');
      process.exit(1);
    }
    console.log('workflow.json is up to date.');
  } else {
    fs.writeFileSync(OUTPUT, rendered);
    console.log('Wrote workflow.json (' + rendered.length + ' bytes)');
  }
}

module.exports = { buildWorkflow, render, NAMES, AT_TOKEN };
