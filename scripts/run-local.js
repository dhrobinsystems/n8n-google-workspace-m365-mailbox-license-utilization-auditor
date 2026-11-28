#!/usr/bin/env node
'use strict';

/*
 * Local runner. Runs the same audit as the n8n workflow.
 *
 *   node scripts/run-local.js
 *
 * SANDBOX_MODE=true (default) audits the synthetic fixtures with no network access.
 * SANDBOX_MODE=false makes read-only API calls using the credentials in .env.
 * DRY_RUN=true (default) prints the summary only. DRY_RUN=false writes the JSON and CSV reports
 * to OUTPUT_DIR. This script never sends Slack messages and never changes any tenant.
 */

const fs = require('fs');
const path = require('path');
const aud = require('../lib/auditor');
const conn = require('../lib/connectors');

const ROOT = path.resolve(__dirname, '..');
const readJson = (p) => JSON.parse(fs.readFileSync(path.resolve(ROOT, p), 'utf8'));

function loadEnv() {
  const env = Object.assign({}, process.env);
  const file = path.join(ROOT, '.env');
  if (fs.existsSync(file)) {
    const parsed = aud.parseEnvFile(fs.readFileSync(file, 'utf8'));
    Object.keys(parsed).forEach((k) => {
      if (env[k] === undefined) env[k] = parsed[k];
    });
  }
  return env;
}

async function main() {
  const env = loadEnv();
  const pricing = readJson(env.PRICING_PATH || 'config/pricing.example.json');
  const prot = readJson(env.PROTECTED_ACCOUNTS_PATH || 'config/protected-accounts.example.json');
  const config = aud.buildConfig(env, { pricing: pricing, protected: prot });
  const logger = aud.createLogger({
    secrets: [env.GOOGLE_SERVICE_ACCOUNT_JSON_B64, env.M365_CLIENT_SECRET, env.SMARTLEAD_API_KEY, env.INSTANTLY_API_KEY, env.SLACK_WEBHOOK_URL]
  });
  if (config.errors.length) {
    logger.error('Configuration error: ' + config.errors.join('; '));
    process.exitCode = 2;
    return;
  }

  let inputs;
  if (config.sandbox) {
    inputs = aud.inputsFromFixtures(
      readJson('fixtures/google-workspace-users.sample.json'),
      readJson('fixtures/m365-users.sample.json'),
      readJson('fixtures/sequencer-mailboxes.sample.json')
    );
  } else {
    inputs = await conn.fetchAll({ env: env, request: conn.createFetchRequest() });
  }

  const report = aud.runAudit(inputs, config, new Date().toISOString());
  const c = report.counts;
  const w = report.waste;
  console.log('Mode: SANDBOX_MODE=' + config.sandbox + ' DRY_RUN=' + config.dryRun + ' (data source: ' + report.mode.data_source + ')');
  console.log('Google Workspace seats in use: ' + c.google_seats_in_use + '/' + c.google_seats + ' (' + report.utilization.google_percent + '%)');
  console.log('Microsoft 365 seats in use:    ' + c.m365_seats_in_use + '/' + c.m365_seats + ' (' + report.utilization.m365_percent + '%)');
  console.log('Unused paid seats: ' + c.unused_paid_seats + ', orphaned sequencer mailboxes: ' + c.orphaned_sequencer_mailboxes + ', orphaned aliases: ' + c.orphaned_aliases);
  console.log('Estimated waste: ' + w.currency + ' ' + w.monthly.toFixed(2) + ' per month, ' + w.currency + ' ' + w.annual.toFixed(2) + ' per year');
  report.warnings.forEach((m) => logger.warn(m));

  if (config.dryRun) {
    console.log('DRY_RUN=true: no files written. Set DRY_RUN=false to write reports to ' + (env.OUTPUT_DIR || 'output') + '/.');
    return;
  }
  const dir = path.resolve(ROOT, env.OUTPUT_DIR || 'output');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'audit-report.json'), JSON.stringify(report, null, 2) + '\n');
  fs.writeFileSync(path.join(dir, 'audit-report.csv'), aud.buildCsv(report));
  console.log('Wrote ' + path.join(dir, 'audit-report.json') + ' and audit-report.csv');
}

main().catch((e) => {
  console.error(aud.redact(e));
  process.exitCode = 1;
});
