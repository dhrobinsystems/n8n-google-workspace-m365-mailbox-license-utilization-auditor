'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');

const aud = require('../lib/auditor');
const conn = require('../lib/connectors');
const { render, NAMES } = require('../scripts/build-workflow');
const { validateWorkflow, ALLOWED_HOSTS } = require('../scripts/validate-workflow');

const ROOT = path.join(__dirname, '..');
const readText = (rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8');
const readJson = (rel) => JSON.parse(readText(rel));

const FIX = {
  google: readJson('fixtures/google-workspace-users.sample.json'),
  m365: readJson('fixtures/m365-users.sample.json'),
  seq: readJson('fixtures/sequencer-mailboxes.sample.json'),
  expected: readJson('fixtures/expected-audit-report.sample.json')
};
const SOURCES = { pricing: readJson('config/pricing.example.json'), protected: readJson('config/protected-accounts.example.json') };
const NOW = '2026-01-01T00:00:00.000Z';

const cfgFrom = (env) => aud.buildConfig(env || {}, SOURCES);
const fixtureInputs = () => aud.inputsFromFixtures(FIX.google, FIX.m365, FIX.seq);
const runFixture = (env) => aud.runAudit(fixtureInputs(), cfgFrom(env), NOW);

// Secret-shaped test values are assembled at runtime so no token-like string is written into the repo.
const FAKE_KEY = ['zzz', 'TEST', 'fake', 'key', '0123456789'].join('_');
const FAKE_BEARER = ['Bearer', FAKE_KEY].join(' ');
const FAKE_JWT = ['eyJ' + 'zzzzTESTheader', 'zzzzTESTpayload0', 'zzzzTESTsignature'].join('.');
const FAKE_PEM = ['-----BEGIN ' + 'PRIVATE KEY-----', 'zzzzTESTkeybody', '-----END ' + 'PRIVATE KEY-----'].join('\n');
const FAKE_WEBHOOK = ['https:', '', 'hooks.slack.com', 'services', 'zzz_TEST_webhook'].join('/');
const FAKE_EMAIL = 'alex.rivera@' + 'example.com';

// ---------------------------------------------------------------------------
// Normalization and configuration
// ---------------------------------------------------------------------------

test('normalizeEmail lowercases, trims, strips plus tags, and optionally ignores dots', () => {
  assert.deepEqual(aud.normalizeEmail('  Sam.Carter@Send.Example.ORG '), { display: 'sam.carter@send.example.org', key: 'sam.carter@send.example.org' });
  assert.equal(aud.normalizeEmail('plus.tester+warmup@send.example.org').key, 'plus.tester@send.example.org');
  assert.equal(aud.normalizeEmail('plus.tester+warmup@send.example.org').display, 'plus.tester+warmup@send.example.org');
  assert.equal(aud.normalizeEmail('plus.tester+warmup@send.example.org', { stripPlus: false }).key, 'plus.tester+warmup@send.example.org');
  assert.equal(aud.normalizeEmail('first.last@send.example.org').key, 'first.last@send.example.org');
  assert.equal(aud.normalizeEmail('first.last@send.example.org', { ignoreDots: true }).key, 'firstlast@send.example.org');
  assert.equal(aud.normalizeEmail('mailto:<Sam@Send.Example.Org>').display, 'sam@send.example.org');
  ['', 'nope', 'a@b', 'a b@send.example.org', '@send.example.org', null, undefined].forEach((v) => assert.equal(aud.normalizeEmail(v), null, String(v)));
});

test('parseBool falls back to the supplied safe default', () => {
  assert.equal(aud.parseBool(undefined, true), true);
  assert.equal(aud.parseBool('', true), true);
  assert.equal(aud.parseBool('maybe', true), true);
  assert.equal(aud.parseBool('false', true), false);
  assert.equal(aud.parseBool('YES', false), true);
});

test('config defaults are safe: sandbox and dry run on, notifications off', () => {
  const c = cfgFrom({});
  assert.equal(c.sandbox, true);
  assert.equal(c.dryRun, true);
  assert.equal(c.allowNotify, false);
  assert.equal(cfgFrom({ SANDBOX_MODE: 'perhaps', DRY_RUN: 'perhaps' }).sandbox, true);
  assert.equal(cfgFrom({ SANDBOX_MODE: 'perhaps', DRY_RUN: 'perhaps' }).dryRun, true);
  assert.equal(c.errors.length, 0);
  assert.deepEqual(c.pricing, { currency: 'USD', googleMonthlyCents: 720, m365MonthlyCents: 600 });
});

test('notifications need both DRY_RUN=false and SANDBOX_MODE=false', () => {
  assert.equal(cfgFrom({ DRY_RUN: 'false' }).allowNotify, false);
  assert.equal(cfgFrom({ SANDBOX_MODE: 'false' }).allowNotify, false);
  assert.equal(cfgFrom({ DRY_RUN: 'false', SANDBOX_MODE: 'false' }).allowNotify, true);
});

test('config validates pricing, currency, patterns, and ignores placeholders', () => {
  assert.ok(aud.buildConfig({}, { pricing: {}, protected: {} }).errors.length >= 2);
  assert.ok(cfgFrom({ GOOGLE_SEAT_COST_MONTHLY: '-1' }).errors.length > 0);
  assert.ok(cfgFrom({ CURRENCY: 'DOLLARS' }).errors.length > 0);
  assert.ok(aud.buildConfig({}, { pricing: SOURCES.pricing, protected: { protected_patterns: ['(unclosed'] } }).errors.length > 0);
  const placeholder = cfgFrom({ GOOGLE_SEAT_COST_MONTHLY: 'replace_with_a_price', SLACK_WEBHOOK_URL: 'replace_with_your_slack_incoming_webhook_url' });
  assert.equal(placeholder.pricing.googleMonthlyCents, 720);
  assert.equal(placeholder.slack.hasWebhook, false);
  assert.equal(cfgFrom({ GOOGLE_SEAT_COST_MONTHLY: '8.15', M365_SEAT_COST_MONTHLY: '5.5', CURRENCY: 'eur' }).pricing.googleMonthlyCents, 815);
  assert.ok(cfgFrom({ MANAGED_DOMAINS: 'send.example.org,not a domain' }).warnings.some((w) => /MANAGED_DOMAINS/.test(w)));
});

test('config never contains credentials', () => {
  const c = cfgFrom({ SLACK_WEBHOOK_URL: FAKE_WEBHOOK, SMARTLEAD_API_KEY: FAKE_KEY });
  const text = JSON.stringify(c);
  assert.ok(!text.includes(FAKE_KEY) && !text.includes('hooks.slack.com'));
  assert.equal(c.slack.hasWebhook, true);
});

test('Google users: states, aliases, system aliases, invalid addresses', () => {
  const systemAlias = 'sam@' + 'send.example.org.test-google-a.com';
  const res = aud.normalizeGoogleUsers(
    [
      { id: 'zzz_TEST_a', primaryEmail: 'Sam@Send.Example.Org', aliases: ['S@send.example.org', 's@send.example.org', 'sam@send.example.org'], nonEditableAliases: [systemAlias, 'ne@send.example.org'], isAdmin: true },
      { id: 'zzz_TEST_b', primaryEmail: 'b@send.example.org', suspended: true },
      { id: 'zzz_TEST_c', primaryEmail: 'c@send.example.org', archived: true },
      { id: 'zzz_TEST_d', primaryEmail: 'd@send.example.org', isMailboxSetup: false },
      { id: 'zzz_TEST_e', primaryEmail: 'not-an-address' }
    ],
    {}
  );
  assert.equal(res.accounts.length, 4);
  assert.deepEqual(res.accounts[0].aliases.map((a) => a.display), ['s@send.example.org', 'ne@send.example.org']);
  assert.equal(res.accounts[0].admin, true);
  assert.deepEqual(res.accounts.map((a) => a.state), ['active', 'suspended', 'archived', 'active']);
  assert.equal(res.accounts[3].mailbox, false);
  assert.equal(res.warnings.length, 1);
  assert.ok(!res.warnings[0].includes('not-an-address'));
});

test('Microsoft 365 users: primary SMTP, aliases, system aliases, states, guests', () => {
  const sysAlias = 'smtp:x@' + 'zzz-tenant.on' + 'microsoft.com';
  const res = aud.normalizeM365Users(
    [
      { id: 'zzz_TEST_1', userPrincipalName: 'a@outbound.example.net', mail: 'a@outbound.example.net', proxyAddresses: ['smtp:alias@outbound.example.net', 'SMTP:a@outbound.example.net', sysAlias], accountEnabled: true, assignedLicenses: [{ skuId: 'zzz_TEST_sku' }] },
      { id: 'zzz_TEST_2', userPrincipalName: 'b@outbound.example.net', mail: 'b@outbound.example.net', proxyAddresses: [], accountEnabled: false, assignedLicenses: [{ skuId: 'zzz_TEST_sku' }] },
      { id: 'zzz_TEST_3', userPrincipalName: 'c@outbound.example.net', mail: null, proxyAddresses: [], accountEnabled: true, assignedLicenses: [] },
      { id: 'zzz_TEST_4', userPrincipalName: 'g@outbound.example.net', mail: 'g@example.com', userType: 'Guest', assignedLicenses: [] },
      { id: 'zzz_TEST_5', userPrincipalName: 'nonsense', mail: null, proxyAddresses: [] }
    ],
    {}
  );
  assert.equal(res.guestsSkipped, 1);
  assert.equal(res.accounts.length, 3);
  assert.equal(res.accounts[0].primary.display, 'a@outbound.example.net');
  assert.deepEqual(res.accounts[0].aliases.map((x) => x.display), ['alias@outbound.example.net']);
  assert.deepEqual(res.accounts.map((a) => a.state), ['active', 'disabled', 'unlicensed']);
  assert.deepEqual(res.accounts.map((a) => a.mailbox), [true, true, false]);
  assert.equal(res.warnings.length, 1);
});

test('sequencer mailbox statuses for Smartlead and Instantly', () => {
  const sl = aud.normalizeSmartleadMailboxes(
    [
      { id: 1, from_email: 'a@send.example.org', is_smtp_success: true, is_imap_success: true },
      { id: 2, from_email: 'b@send.example.org', is_smtp_success: false, is_imap_success: true },
      { id: 3, from_email: 'c@send.example.org', is_smtp_success: true, is_imap_success: false },
      { id: 4, from_email: 'd@send.example.org', is_disabled: true },
      { id: 5, from_email: 'broken' }
    ],
    {}
  );
  assert.deepEqual(sl.mailboxes.map((m) => m.status), ['active', 'error', 'error', 'paused']);
  assert.equal(sl.skipped, 1);
  assert.equal(sl.mailboxes[0].id, '1');
  const ins = aud.normalizeInstantlyMailboxes(
    [{ email: 'a@send.example.org', status: 1 }, { email: 'b@send.example.org', status: 2 }, { email: 'c@send.example.org', status: -1 }, { email: 'd@send.example.org', status: -3 }, { email: 'e@send.example.org' }],
    {}
  );
  assert.deepEqual(ins.mailboxes.map((m) => m.status), ['active', 'paused', 'error', 'error', 'unknown']);
  assert.deepEqual(ins.mailboxes.map((m) => m.active), [true, false, false, false, false]);
});

// ---------------------------------------------------------------------------
// Reconciliation
// ---------------------------------------------------------------------------

test('fixture parity: the audit of the sample fixtures equals expected-audit-report.sample.json', () => {
  assert.deepEqual(runFixture(), FIX.expected);
});

test('fixture audit: every finding, count, and cost is as designed', () => {
  const r = runFixture();
  const seats = r.findings.unused_paid_seats.map((s) => s.provider + ' ' + s.address + ' ' + s.reason);
  assert.deepEqual(seats, [
    'google casey.lin@send.example.org not_in_sequencer',
    'google jo.rivera@send.example.org not_in_sequencer',
    'google kim.nguyen@send.example.org sequencer_mailbox_inactive',
    'm365 drew.young@outbound.example.net not_in_sequencer',
    'm365 robin.shah@outbound.example.net not_in_sequencer'
  ]);
  assert.deepEqual(
    r.findings.orphaned_sequencer_mailboxes.map((m) => m.platform + ' ' + m.address + ' ' + m.reason),
    [
      'instantly jamie.fox@outbound.example.net directory_user_unlicensed',
      'smartlead ghost.sender@send.example.org not_found_in_directory',
      'smartlead pat.ellis@send.example.org directory_user_suspended',
      'smartlead taylor.reed@outbound.example.net directory_user_disabled'
    ]
  );
  assert.deepEqual(
    r.findings.orphaned_aliases.map((a) => a.alias + ' ' + a.reason),
    [
      'jo.sales@send.example.org unused_seat',
      'jo@send.example.org unused_seat',
      'pat@send.example.org deprovisioned_seat',
      'rshah@outbound.example.net unused_seat',
      't.reed@outbound.example.net deprovisioned_seat'
    ]
  );
  assert.deepEqual(r.protected_excluded.map((p) => p.address + ' ' + p.protected_by), [
    'admin.root@example.com google_admin',
    'billing@example.com address',
    'ceo@example.com address',
    'accounts@outbound.example.net pattern'
  ]);
  assert.deepEqual(r.out_of_scope_mailboxes, [{ platform: 'smartlead', address: 'warm@relay.example.net', platform_status: 'active' }]);
  assert.equal(r.waste.monthly, 33.6);
  assert.equal(r.waste.annual, 403.2);
  assert.deepEqual(r.waste.by_provider, { google: { unused_seats: 3, monthly: 21.6, annual: 259.2 }, m365: { unused_seats: 2, monthly: 12, annual: 144 } });
  assert.deepEqual(r.utilization, { google_percent: 33.3, m365_percent: 40 });
  assert.equal(r.counts.google_seats, 9);
  assert.equal(r.counts.m365_seats, 5);
  assert.equal(r.counts.m365_guests_skipped, 1);
  assert.equal(r.counts.sequencer_mailboxes, 12);
  assert.equal(r.counts.sequencer_mailboxes_active, 10);
});

test('protected accounts are matched by address, pattern, and Google admin, and only listed when unused', () => {
  const r = runFixture();
  const by = {};
  r.protected_excluded.forEach((p) => {
    by[p.address] = p.protected_by;
  });
  assert.deepEqual(by, { 'ceo@example.com': 'address', 'billing@example.com': 'address', 'admin.root@example.com': 'google_admin', 'accounts@outbound.example.net': 'pattern' });
  const noAdmin = runFixture({ PROTECT_GOOGLE_ADMINS: 'false' });
  assert.ok(noAdmin.findings.unused_paid_seats.some((s) => s.address === 'admin.root@example.com'));
  const used = aud.runAudit(
    { google: [{ id: 'zzz_TEST_x', primaryEmail: 'ceo@example.com', isMailboxSetup: true }], m365: null, smartlead: [{ id: 's1', from_email: 'ceo@example.com', is_smtp_success: true, is_imap_success: true }], instantly: null, source: 'test' },
    cfgFrom({}),
    NOW
  );
  assert.equal(used.protected_excluded.length, 0);
  assert.equal(used.counts.google_seats_in_use, 1);
});

test('plus-tag, alias, case, and whitespace matching', () => {
  const r = runFixture();
  const flagged = r.findings.unused_paid_seats.map((s) => s.address);
  ['lee.morgan@send.example.org', 'plus.tester@send.example.org', 'alex.kim@outbound.example.net', 'casey.stone@outbound.example.net', 'sam.carter@send.example.org'].forEach((a) =>
    assert.ok(flagged.indexOf(a) === -1, a + ' should be in use')
  );
  const strict = runFixture({ NORMALIZE_STRIP_PLUS: 'false' });
  assert.equal(strict.counts.unused_paid_seats, 6);
  assert.ok(strict.findings.unused_paid_seats.some((s) => s.address === 'plus.tester@send.example.org'));
  assert.ok(strict.findings.orphaned_sequencer_mailboxes.some((m) => m.address === 'plus.tester+warmup@send.example.org'));
});

test('dot normalization is optional', () => {
  const inputs = {
    google: [{ id: 'zzz_TEST_x', primaryEmail: 'first.last@send.example.org', isMailboxSetup: true }],
    m365: null,
    smartlead: [{ id: 's1', from_email: 'firstlast@send.example.org', is_smtp_success: true, is_imap_success: true }],
    instantly: null,
    source: 'test'
  };
  const off = aud.runAudit(inputs, cfgFrom({ NORMALIZE_IGNORE_DOTS: 'false' }), NOW);
  assert.equal(off.counts.unused_paid_seats, 1);
  assert.equal(off.counts.orphaned_sequencer_mailboxes, 1);
  const on = aud.runAudit(inputs, cfgFrom({ NORMALIZE_IGNORE_DOTS: 'true' }), NOW);
  assert.equal(on.counts.unused_paid_seats, 0);
  assert.equal(on.counts.orphaned_sequencer_mailboxes, 0);
});

test('a paused sequencer mailbox does not count as active, an active one on another platform does', () => {
  const base = { google: [{ id: 'zzz_TEST_x', primaryEmail: 'a@send.example.org', isMailboxSetup: true }], m365: null, smartlead: null, source: 'test' };
  const pausedOnly = aud.runAudit(Object.assign({ instantly: [{ email: 'a@send.example.org', status: 2 }] }, base), cfgFrom({}), NOW);
  assert.equal(pausedOnly.findings.unused_paid_seats[0].reason, 'sequencer_mailbox_inactive');
  assert.deepEqual(pausedOnly.findings.unused_paid_seats[0].sequencer_matches, [{ platform: 'instantly', status: 'paused' }]);
  const both = aud.runAudit(
    Object.assign({ instantly: [{ email: 'a@send.example.org', status: 2 }], smartlead: [{ id: 's1', from_email: 'a@send.example.org' }] }, { google: base.google, m365: null, source: 'test' }),
    cfgFrom({}),
    NOW
  );
  assert.equal(both.counts.unused_paid_seats, 0);
});

test('orphan reasons cover suspended, archived, disabled, unlicensed, and no mailbox', () => {
  const inputs = {
    google: [
      { id: 'zzz_TEST_1', primaryEmail: 's@send.example.org', suspended: true },
      { id: 'zzz_TEST_2', primaryEmail: 'a@send.example.org', archived: true },
      { id: 'zzz_TEST_3', primaryEmail: 'n@send.example.org', isMailboxSetup: false }
    ],
    m365: [
      { id: 'zzz_TEST_4', userPrincipalName: 'd@outbound.example.net', mail: 'd@outbound.example.net', accountEnabled: false, assignedLicenses: [{ skuId: 'zzz_TEST_sku' }] },
      { id: 'zzz_TEST_5', userPrincipalName: 'u@outbound.example.net', mail: 'u@outbound.example.net', accountEnabled: true, assignedLicenses: [] }
    ],
    smartlead: ['s', 'a', 'n'].map((l, i) => ({ id: i + 1, from_email: l + '@send.example.org' })).concat(['d', 'u'].map((l, i) => ({ id: 10 + i, from_email: l + '@outbound.example.net' }))),
    instantly: null,
    source: 'test'
  };
  const r = aud.runAudit(inputs, cfgFrom({}), NOW);
  const reasons = {};
  r.findings.orphaned_sequencer_mailboxes.forEach((m) => {
    reasons[m.address] = m.reason;
  });
  assert.deepEqual(reasons, {
    's@send.example.org': 'directory_user_suspended',
    'a@send.example.org': 'directory_user_archived',
    'n@send.example.org': 'directory_user_no_mailbox',
    'd@outbound.example.net': 'directory_user_disabled',
    'u@outbound.example.net': 'directory_user_unlicensed'
  });
  assert.equal(r.counts.unused_paid_seats, 0);
});

test('aliases of unlicensed Microsoft 365 users (for example shared mailboxes) are not flagged', () => {
  const r = aud.runAudit(
    {
      google: null,
      m365: [{ id: 'zzz_TEST_1', userPrincipalName: 'shared@outbound.example.net', mail: 'shared@outbound.example.net', proxyAddresses: ['SMTP:shared@outbound.example.net', 'smtp:sales@outbound.example.net'], accountEnabled: true, assignedLicenses: [] }],
      smartlead: [{ id: 's1', from_email: 'x@outbound.example.net' }],
      instantly: null,
      source: 'test'
    },
    cfgFrom({}),
    NOW
  );
  assert.equal(r.counts.orphaned_aliases, 0);
});

test('managed domains: explicit list overrides the domains derived from the directories', () => {
  const inputs = fixtureInputs();
  const derived = aud.runAudit(inputs, cfgFrom({}), NOW);
  assert.equal(derived.counts.out_of_scope_sequencer_mailboxes, 1);
  const explicit = aud.runAudit(inputs, cfgFrom({ MANAGED_DOMAINS: 'send.example.org,outbound.example.net,relay.example.net' }), NOW);
  assert.equal(explicit.counts.out_of_scope_sequencer_mailboxes, 0);
  assert.ok(explicit.findings.orphaned_sequencer_mailboxes.some((m) => m.address === 'warm@relay.example.net' && m.reason === 'not_found_in_directory'));
  const narrow = aud.runAudit(inputs, cfgFrom({ MANAGED_DOMAINS: 'send.example.org' }), NOW);
  assert.ok(!narrow.findings.orphaned_sequencer_mailboxes.some((m) => /outbound\.example\.net$/.test(m.address) && m.reason === 'not_found_in_directory'));
});

test('cost math is exact in cents and annual is twelve times monthly', () => {
  const inputs = {
    google: [1, 2, 3].map((n) => ({ id: 'zzz_TEST_' + n, primaryEmail: 'u' + n + '@send.example.org', isMailboxSetup: true })),
    m365: null,
    smartlead: [{ id: 's1', from_email: 'other@send.example.org' }],
    instantly: null,
    source: 'test'
  };
  const r = aud.runAudit(inputs, cfgFrom({ GOOGLE_SEAT_COST_MONTHLY: '0.1' }), NOW);
  assert.equal(r.waste.monthly, 0.3);
  assert.equal(r.waste.annual, 3.6);
  const r2 = aud.runAudit(inputs, cfgFrom({ GOOGLE_SEAT_COST_MONTHLY: '7.33', CURRENCY: 'EUR' }), NOW);
  assert.equal(r2.waste.monthly, 21.99);
  assert.equal(r2.waste.annual, 263.88);
  assert.equal(r2.waste.currency, 'EUR');
});

test('an empty tenant produces zero waste and zero utilization without dividing by zero', () => {
  const r = aud.runAudit({ google: [], m365: [], smartlead: [], instantly: [], source: 'test' }, cfgFrom({}), NOW);
  assert.equal(r.waste.monthly, 0);
  assert.deepEqual(r.utilization, { google_percent: 0, m365_percent: 0 });
  assert.equal(aud.findingsTotal(r), 0);
});

test('seats are not double counted when the same mailbox is on both platforms', () => {
  const r = runFixture();
  assert.equal(r.counts.google_seats_in_use, 3);
  assert.equal(r.findings.unused_paid_seats.filter((s) => s.address === 'sam.carter@send.example.org').length, 0);
});

// ---------------------------------------------------------------------------
// Reports, Slack, redaction
// ---------------------------------------------------------------------------

test('CSV report has one row per finding and neutralizes formula characters', () => {
  const csv = aud.buildCsv(FIX.expected);
  const lines = csv.trim().split('\n');
  assert.equal(lines[0], 'category,provider,address,primary_address,reason,sequencer_status,monthly_cost,currency');
  assert.equal(lines.length, 1 + 5 + 4 + 5);
  assert.ok(lines[1].indexOf('unused_paid_seat,google,casey.lin@send.example.org') === 0);
  assert.ok(lines.some((l) => /kim\.nguyen.*sequencer_mailbox_inactive,smartlead:error,7\.20,USD/.test(l)));
  const evil = JSON.parse(JSON.stringify(FIX.expected));
  evil.findings.orphaned_aliases = [{ category: 'orphaned_alias', provider: 'google', alias: '=cmd@send.example.org', primary_address: 'a@send.example.org', reason: 'unused_seat', in_sequencer: false }];
  assert.ok(aud.buildCsv(evil).indexOf("'=cmd@send.example.org") !== -1);
});

test('Slack payload has counts and cost only unless addresses are enabled', () => {
  const plain = aud.buildSlackPayload(FIX.expected, cfgFrom({}));
  const text = JSON.stringify(plain);
  assert.ok(text.indexOf('@') === -1);
  assert.ok(/USD 33\.60 per month/.test(text) && /USD 403\.20 per year/.test(text));
  assert.ok(/Unused paid seats: 5/.test(text));
  const withAddresses = JSON.stringify(aud.buildSlackPayload(FIX.expected, cfgFrom({ SLACK_INCLUDE_ADDRESSES: 'true' })));
  assert.ok(withAddresses.indexOf('casey.lin@send.example.org') !== -1);
  assert.ok((withAddresses.match(/seat: |orphan: /g) || []).length <= 10);
});

test('shouldNotify needs live flags, a webhook, and findings', () => {
  const live = { DRY_RUN: 'false', SANDBOX_MODE: 'false', SLACK_WEBHOOK_URL: FAKE_WEBHOOK };
  assert.equal(aud.shouldNotify(FIX.expected, cfgFrom(live)), true);
  assert.equal(aud.shouldNotify(FIX.expected, cfgFrom(Object.assign({}, live, { DRY_RUN: 'true' }))), false);
  assert.equal(aud.shouldNotify(FIX.expected, cfgFrom(Object.assign({}, live, { SANDBOX_MODE: 'true' }))), false);
  assert.equal(aud.shouldNotify(FIX.expected, cfgFrom({ DRY_RUN: 'false', SANDBOX_MODE: 'false' })), false);
  const clean = aud.runAudit({ google: [], m365: [], smartlead: [], instantly: [], source: 'test' }, cfgFrom(live), NOW);
  assert.equal(aud.shouldNotify(clean, cfgFrom(live)), false);
});

test('redact masks tokens, API keys, JWTs, private keys, webhook URLs, emails, and literal secrets', () => {
  const text = aud.redact(
    [FAKE_BEARER, 'GET /x?api_key=' + FAKE_KEY + '&offset=0', FAKE_JWT, FAKE_PEM, FAKE_WEBHOOK, 'contact ' + FAKE_EMAIL, 'literal zzz_TEST_literal_secret_value'].join('\n'),
    ['zzz_TEST_literal_secret_value']
  );
  [FAKE_KEY, FAKE_JWT, 'zzzzTESTkeybody', 'zzz_TEST_webhook', FAKE_EMAIL, 'zzz_TEST_literal_secret_value'].forEach((s) => assert.ok(text.indexOf(s) === -1, s));
  assert.ok(text.indexOf('Bearer [REDACTED]') !== -1);
  assert.ok(text.indexOf('api_key=[REDACTED]') !== -1);
  assert.ok(text.indexOf('[REDACTED_EMAIL]') !== -1);
  assert.ok(aud.redact(new Error('failed for ' + FAKE_EMAIL)).indexOf(FAKE_EMAIL) === -1);
  assert.ok(aud.redact({ headers: { Authorization: FAKE_BEARER }, user: FAKE_EMAIL }).indexOf(FAKE_KEY) === -1);
  assert.equal(aud.redact(undefined), '');
});

test('logger redacts every line and respects levels', () => {
  const lines = [];
  const log = aud.createLogger({ sink: (l) => lines.push(l), secrets: ['zzz_TEST_secret_value'] });
  log.info('mail ' + FAKE_EMAIL + ' zzz_TEST_secret_value');
  log.debug('hidden');
  assert.equal(lines.length, 1);
  assert.ok(lines[0].indexOf(FAKE_EMAIL) === -1 && lines[0].indexOf('zzz_TEST_secret_value') === -1);
});

// ---------------------------------------------------------------------------
// Connectors against fake APIs
// ---------------------------------------------------------------------------

const KEYPAIR = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const SA_JSON = JSON.stringify({
  type: 'service_account',
  client_email: 'zzz-test-sa@zzz-test-project.example.com',
  private_key: KEYPAIR.privateKey.export({ type: 'pkcs8', format: 'pem' })
});
const LIVE_ENV = {
  SANDBOX_MODE: 'false',
  DRY_RUN: 'false',
  GOOGLE_SERVICE_ACCOUNT_JSON_B64: Buffer.from(SA_JSON).toString('base64'),
  GOOGLE_ADMIN_SUBJECT: 'admin@example.com',
  M365_TENANT_ID: 'zzz-test-tenant.example.com',
  M365_CLIENT_ID: 'zzz_TEST_client_id',
  M365_CLIENT_SECRET: 'zzz_TEST_client_secret_value',
  SMARTLEAD_API_KEY: 'zzz_TEST_smartlead_key_000',
  INSTANTLY_API_KEY: 'zzz_TEST_instantly_key_000',
  SLACK_WEBHOOK_URL: 'https://hooks.example.com/services/zzz_TEST_webhook'
};
const SECRET_VALUES = [LIVE_ENV.GOOGLE_SERVICE_ACCOUNT_JSON_B64, LIVE_ENV.M365_CLIENT_SECRET, LIVE_ENV.SMARTLEAD_API_KEY, LIVE_ENV.INSTANTLY_API_KEY, 'zzz_TEST_google_access_token', 'zzz_TEST_graph_access_token'];

function makeFakeApis(options) {
  const o = options || {};
  const calls = [];
  const page = (list, start, size) => list.slice(start, start + size);
  async function request(req) {
    const u = new URL(req.url);
    const q = u.searchParams;
    calls.push({ method: req.method, host: u.host, path: u.pathname });
    if (o.override) {
      const forced = o.override(u, req, calls.length);
      if (forced) return forced;
    }
    const json = (body, status) => ({ status: status || 200, headers: {}, body: body });
    if (u.host === 'oauth2.googleapis.com' && req.method === 'POST') {
      const [h, c, s] = req.form.assertion.split('.');
      const ok = crypto.createVerify('RSA-SHA256').update(h + '.' + c).verify(KEYPAIR.publicKey, Buffer.from(s, 'base64url'));
      const claims = JSON.parse(Buffer.from(c, 'base64url').toString('utf8'));
      if (!ok || claims.scope !== conn.GOOGLE_SCOPE || claims.sub !== LIVE_ENV.GOOGLE_ADMIN_SUBJECT) return json({ error: 'invalid_grant', error_description: 'bad assertion' }, 400);
      return json({ access_token: 'zzz_TEST_google_access_token' });
    }
    if (u.host === 'admin.googleapis.com') {
      if (req.headers.Authorization !== 'Bearer ' + 'zzz_TEST_google_access_token') return json({ error: { message: 'unauthorized' } }, 401);
      const start = Number(q.get('pageToken') || 0);
      const users = page(FIX.google.users, start, 4);
      return json({ users: users, nextPageToken: start + 4 < FIX.google.users.length ? String(start + 4) : undefined });
    }
    if (u.host === 'login.microsoftonline.com' && req.method === 'POST') {
      if (req.form.client_secret !== LIVE_ENV.M365_CLIENT_SECRET || req.form.client_id !== LIVE_ENV.M365_CLIENT_ID) return json({ error: 'invalid_client' }, 401);
      return json({ access_token: 'zzz_TEST_graph_access_token' });
    }
    if (u.host === 'graph.microsoft.com') {
      if (req.headers.Authorization !== 'Bearer ' + 'zzz_TEST_graph_access_token') return json({ error: { message: 'unauthorized' } }, 401);
      const start = Number(q.get('$skiptoken') || 0);
      const next = start + 3 < FIX.m365.value.length ? 'https://graph.microsoft.com/v1.0/users?$skiptoken=' + (start + 3) : undefined;
      return json({ value: page(FIX.m365.value, start, 3), '@odata.nextLink': next });
    }
    if (u.host === 'server.smartlead.ai') {
      if (q.get('api_key') !== LIVE_ENV.SMARTLEAD_API_KEY) return json({ message: 'invalid api key ' + q.get('api_key') }, 401);
      const all = o.smartlead || FIX.seq.smartlead;
      return json(page(all, Number(q.get('offset')), Number(q.get('limit'))));
    }
    if (u.host === 'api.instantly.ai') {
      if (req.headers.Authorization !== 'Bearer ' + LIVE_ENV.INSTANTLY_API_KEY) return json({ message: 'unauthorized' }, 401);
      const all = FIX.seq.instantly.items;
      const start = Number(q.get('starting_after') || 0);
      const items = page(all, start, 3);
      return json({ items: items, next_starting_after: start + 3 < all.length ? String(start + 3) : null });
    }
    return json({ message: 'not found' }, 404);
  }
  return { request: request, calls: calls };
}

const noSleep = async () => {};

test('Google assertion is a valid RS256 JWT with the read-only scope', () => {
  const sa = conn.parseServiceAccount(LIVE_ENV.GOOGLE_SERVICE_ACCOUNT_JSON_B64);
  const jwt = conn.buildGoogleAssertion(sa, 'admin@example.com', 1700000000);
  const [h, c, s] = jwt.split('.');
  assert.equal(JSON.parse(Buffer.from(h, 'base64url').toString()).alg, 'RS256');
  const claims = JSON.parse(Buffer.from(c, 'base64url').toString());
  assert.equal(claims.scope, 'https://www.googleapis.com/auth/admin.directory.user.readonly');
  assert.equal(claims.iss, sa.client_email);
  assert.equal(claims.sub, 'admin@example.com');
  assert.equal(claims.exp - claims.iat, 3600);
  assert.ok(crypto.createVerify('RSA-SHA256').update(h + '.' + c).verify(KEYPAIR.publicKey, Buffer.from(s, 'base64url')));
});

test('service account parsing errors never echo the input', () => {
  assert.throws(() => conn.parseServiceAccount('not base64 json ' + FAKE_KEY), (e) => e instanceof conn.ConnectorError && e.message.indexOf(FAKE_KEY) === -1);
  assert.throws(() => conn.parseServiceAccount(Buffer.from('{}').toString('base64')), conn.ConnectorError);
});

test('Google users are fetched across pages with a read-only GET', async () => {
  const fake = makeFakeApis();
  const users = await conn.fetchGoogleUsers({ env: LIVE_ENV, request: fake.request, sleep: noSleep });
  assert.equal(users.length, FIX.google.users.length);
  assert.equal(fake.calls.filter((c) => c.host === 'admin.googleapis.com').length, 3);
  assert.deepEqual(fake.calls.map((c) => c.method).filter((m, i, a) => a.indexOf(m) === i).sort(), ['GET', 'POST']);
});

test('Google fetch fails closed: missing subject, zero users, auth errors, retry on 429', async () => {
  const fake = makeFakeApis();
  const noSubject = Object.assign({}, LIVE_ENV, { GOOGLE_ADMIN_SUBJECT: 'replace_with_admin_address_to_impersonate' });
  await assert.rejects(conn.fetchGoogleUsers({ env: noSubject, request: fake.request, sleep: noSleep }), /GOOGLE_ADMIN_SUBJECT/);
  const empty = makeFakeApis({ override: (u) => (u.host === 'admin.googleapis.com' ? { status: 200, headers: {}, body: { users: [] } } : null) });
  await assert.rejects(conn.fetchGoogleUsers({ env: LIVE_ENV, request: empty.request, sleep: noSleep }), /zero users/);
  const denied = makeFakeApis({ override: (u) => (u.host === 'admin.googleapis.com' ? { status: 403, headers: {}, body: { error: { message: 'Not Authorized for ' + FAKE_EMAIL } } } : null) });
  await assert.rejects(conn.fetchGoogleUsers({ env: LIVE_ENV, request: denied.request, sleep: noSleep }), (e) => /403/.test(e.message) && e.message.indexOf(FAKE_EMAIL) === -1);
  const sleeps = [];
  let throttled = 0;
  const slow = makeFakeApis({ override: (u) => (u.host === 'admin.googleapis.com' && throttled++ === 0 ? { status: 429, headers: { 'retry-after': '2' }, body: {} } : null) });
  const users = await conn.fetchGoogleUsers({ env: LIVE_ENV, request: slow.request, sleep: async (ms) => sleeps.push(ms) });
  assert.equal(users.length, FIX.google.users.length);
  assert.deepEqual(sleeps, [2000]);
});

test('Microsoft Graph users are fetched across nextLink pages and foreign hosts are rejected', async () => {
  const fake = makeFakeApis();
  const users = await conn.fetchM365Users({ env: LIVE_ENV, request: fake.request, sleep: noSleep });
  assert.equal(users.length, FIX.m365.value.length);
  assert.equal(fake.calls.filter((c) => c.host === 'graph.microsoft.com').length, 3);
  const evil = makeFakeApis({ override: (u) => (u.host === 'graph.microsoft.com' ? { status: 200, headers: {}, body: { value: FIX.m365.value, '@odata.nextLink': 'https://graph.example.net/v1.0/users?x=1' } } : null) });
  await assert.rejects(conn.fetchM365Users({ env: LIVE_ENV, request: evil.request, sleep: noSleep }), /nextLink/);
  await assert.rejects(conn.fetchM365Users({ env: Object.assign({}, LIVE_ENV, { M365_TENANT_ID: 'bad/tenant?x' }), request: fake.request, sleep: noSleep }), /M365_TENANT_ID/);
  await assert.rejects(conn.fetchM365Users({ env: Object.assign({}, LIVE_ENV, { M365_CLIENT_SECRET: 'zzz_TEST_wrong_secret_value' }), request: fake.request, sleep: noSleep }), (e) => /401/.test(e.message) && e.message.indexOf('zzz_TEST_wrong_secret_value') === -1);
});

test('Smartlead paging uses offset and limit, and errors never include the API key', async () => {
  const big = Array.from({ length: 230 }, (_, i) => ({ id: i, from_email: 'm' + i + '@send.example.org' }));
  const fake = makeFakeApis({ smartlead: big });
  const all = await conn.fetchSmartleadMailboxes({ env: LIVE_ENV, request: fake.request, sleep: noSleep });
  assert.equal(all.length, 230);
  assert.equal(fake.calls.length, 3);
  const bad = makeFakeApis();
  await assert.rejects(
    conn.fetchSmartleadMailboxes({ env: Object.assign({}, LIVE_ENV, { SMARTLEAD_API_KEY: 'zzz_TEST_wrong_key_value' }), request: bad.request, sleep: noSleep }),
    (e) => /401/.test(e.message) && e.message.indexOf('zzz_TEST_wrong_key_value') === -1
  );
});

test('Instantly paging follows the cursor', async () => {
  const fake = makeFakeApis();
  const all = await conn.fetchInstantlyMailboxes({ env: LIVE_ENV, request: fake.request, sleep: noSleep });
  assert.equal(all.length, 5);
  assert.equal(fake.calls.length, 2);
});

test('fetchAll: coverage rules, skipped providers, and zero-mailbox refusal', async () => {
  const fake = makeFakeApis();
  const all = await conn.fetchAll({ env: LIVE_ENV, request: fake.request, sleep: noSleep });
  assert.deepEqual(all.skipped, []);
  const googleOnly = Object.assign({}, LIVE_ENV, { M365_TENANT_ID: '', INSTANTLY_API_KEY: 'replace_with_your_instantly_api_key' });
  const partial = await conn.fetchAll({ env: googleOnly, request: makeFakeApis().request, sleep: noSleep });
  assert.deepEqual(partial.skipped, ['m365', 'instantly']);
  assert.equal(partial.m365, null);
  await assert.rejects(conn.fetchAll({ env: { SMARTLEAD_API_KEY: LIVE_ENV.SMARTLEAD_API_KEY }, request: fake.request }), /directory/);
  await assert.rejects(conn.fetchAll({ env: { M365_TENANT_ID: 'x.example.com', M365_CLIENT_ID: 'a', M365_CLIENT_SECRET: 'b' }, request: fake.request }), /sequencer/);
  const none = makeFakeApis({ smartlead: [], override: (u) => (u.host === 'api.instantly.ai' ? { status: 200, headers: {}, body: { items: [], next_starting_after: null } } : null) });
  await assert.rejects(conn.fetchAll({ env: LIVE_ENV, request: none.request, sleep: noSleep }), /zero mailboxes/);
});

test('live audit through the connectors reproduces the fixture audit, using only read requests', async () => {
  const fake = makeFakeApis();
  const inputs = await conn.fetchAll({ env: LIVE_ENV, request: fake.request, sleep: noSleep });
  const report = aud.runAudit(inputs, cfgFrom(LIVE_ENV), NOW);
  assert.deepEqual(report.findings, FIX.expected.findings);
  assert.deepEqual(report.waste, FIX.expected.waste);
  assert.deepEqual(report.counts, FIX.expected.counts);
  assert.equal(report.mode.data_source, 'live');
  const writes = fake.calls.filter((c) => c.method !== 'GET' && !/token/.test(c.path));
  assert.deepEqual(writes, []);
  assert.deepEqual(fake.calls.filter((c) => c.method === 'POST').map((c) => c.host).sort(), ['login.microsoftonline.com', 'oauth2.googleapis.com']);
  assert.ok(!JSON.stringify(report).includes('zzz_TEST_google_access_token'));
});

test('request adapters: n8n form encoding and JSON parsing, fetch adapter parsing', async () => {
  let seen;
  const n8n = conn.createN8nRequest(async (opts) => {
    seen = opts;
    return { statusCode: 200, headers: { 'retry-after': '1' }, body: '{"ok":true}' };
  });
  const res = await n8n({ method: 'POST', url: 'https://oauth2.googleapis.com/token', headers: { Accept: 'application/json' }, form: { grant_type: 'x', assertion: 'a b' } });
  assert.equal(seen.body, 'grant_type=x&assertion=a%20b');
  assert.equal(seen.headers['Content-Type'], 'application/x-www-form-urlencoded');
  assert.equal(seen.ignoreHttpStatusCodes, true);
  assert.deepEqual(res.body, { ok: true });
  const fetchLike = conn.createFetchRequest({
    fetchImpl: async () => ({ status: 200, text: async () => '{"items":[1]}', headers: new Map([['Retry-After', '3']]) })
  });
  const out = await fetchLike({ method: 'GET', url: 'https://api.instantly.ai/api/v2/accounts', headers: {} });
  assert.deepEqual(out.body, { items: [1] });
  assert.equal(out.headers['retry-after'], '3');
});

// ---------------------------------------------------------------------------
// workflow.json
// ---------------------------------------------------------------------------

test('workflow parity: workflow.json equals the generator output and generation is deterministic', () => {
  assert.equal(readText('workflow.json'), render());
  assert.equal(render(), render());
});

test('workflow structure: required nodes, 14 nodes, inactive, no pin data', () => {
  const wf = readJson('workflow.json');
  assert.equal(wf.nodes.length, 14);
  [NAMES.schedule, NAMES.manual, NAMES.load, NAMES.sandbox, NAMES.fixtures, NAMES.google, NAMES.m365, NAMES.sequencers, NAMES.reconcile, NAMES.summary, NAMES.gate, NAMES.slack].forEach((n) =>
    assert.ok(wf.nodes.some((x) => x.name === n), n)
  );
  assert.equal(wf.active, false);
  assert.deepEqual(wf.pinData, {});
  assert.equal(wf.nodes.find((n) => n.name === NAMES.slack).parameters.url, '={{ $env.SLACK_WEBHOOK_URL }}');
});

test('validator accepts the real workflow', () => {
  const raw = readText('workflow.json');
  assert.deepEqual(validateWorkflow(JSON.parse(raw), raw), []);
});

test('validator rejects secrets, emails, webhook URLs, credential blocks, bad wiring, and unknown env vars', () => {
  const base = () => JSON.parse(readText('workflow.json'));
  const errorsFor = (mutate) => {
    const wf = base();
    mutate(wf);
    return validateWorkflow(wf);
  };
  assert.ok(errorsFor((wf) => (wf.nodes[3].parameters.jsCode += '\nconst x = "' + FAKE_EMAIL + '";')).some((e) => /email/i.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes[3].parameters.jsCode += '\nconst x = "' + FAKE_WEBHOOK + '";')).some((e) => /webhook/i.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes[3].credentials = { someApi: { id: '1', name: 'x' } })).some((e) => /credentials/.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes[3]['instance' + 'Id'] = 'x')).some((e) => new RegExp('instance' + 'Id').test(e)));
  assert.ok(errorsFor((wf) => (wf.connections[NAMES.load].main[0][0].node = 'No Such Node')).some((e) => /unknown node/.test(e)));
  assert.ok(errorsFor((wf) => delete wf.connections[NAMES.sandbox]).some((e) => /not reachable/.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes[3].parameters.jsCode += '\nconst t = $env.SOME_UNKNOWN_SETTING;')).some((e) => /unknown environment variable/.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes[3].parameters.jsCode += '\nconst t = "' + FAKE_BEARER + '";')).some((e) => /bearer/i.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes[3].parameters.jsCode += '\nconst t = "00000000-0000-4000-8000-000000000000";')).some((e) => /GUID/.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes[3].parameters.jsCode += '\nconst t = "https://evil.example.net/x";')).some((e) => /unexpected host/.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes[3].parameters.jsCode += '\nconst t = ;')).some((e) => /does not parse/.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes.find((n) => n.name === NAMES.slack).parameters.url = 'https://hooks.example.com/x')).some((e) => /SLACK_WEBHOOK_URL/.test(e)));
  assert.ok(errorsFor((wf) => (wf.nodes = wf.nodes.filter((n) => n.type !== 'n8n-nodes-base.manualTrigger'))).length > 0);
  assert.ok(errorsFor((wf) => (wf.active = true)).some((e) => /active=false/.test(e)));
});

test('validate-workflow CLI passes on the repository and fails on a tampered copy', () => {
  const ok = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'validate-workflow.js')], { encoding: 'utf8', cwd: ROOT });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /workflow\.json OK/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zzz-test-auditor-'));
  try {
    const tampered = JSON.parse(readText('workflow.json'));
    tampered.nodes[3].parameters.jsCode += '\nconst x = "' + FAKE_EMAIL + '";';
    const file = path.join(dir, 'workflow.json');
    fs.writeFileSync(file, JSON.stringify(tampered));
    const bad = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'validate-workflow.js'), file], { encoding: 'utf8', cwd: ROOT });
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /email/i);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

async function runWorkflow(options) {
  const wf = readJson('workflow.json');
  const byName = new Map(wf.nodes.map((n) => [n.name, n]));
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  let current = NAMES.load;
  let data = [{ json: {} }];
  const visited = [];
  while (current) {
    const node = byName.get(current);
    visited.push(current);
    let out = 0;
    if (node.type === 'n8n-nodes-base.code') {
      const fn = new AsyncFunction('$env', '$input', 'require', 'Buffer', node.parameters.jsCode);
      data = await fn.call({ helpers: options.helpers }, options.env, { first: () => data[0], all: () => data }, require, Buffer);
    } else if (node.type === 'n8n-nodes-base.if') {
      const pathExpr = /\$json\.([A-Za-z0-9_.]+)/.exec(node.parameters.conditions.conditions[0].leftValue)[1];
      const value = pathExpr.split('.').reduce((acc, k) => acc[k], data[0].json);
      out = value ? 0 : 1;
    }
    const link = wf.connections[current];
    current = link && link.main[out] && link.main[out][0] ? link.main[out][0].node : null;
  }
  return { items: data, visited: visited };
}

const stubHelpers = (extra) =>
  Object.assign(
    { prepareBinaryData: async (buf, fileName, mimeType) => ({ data: buf.toString('base64'), fileName: fileName, mimeType: mimeType }) },
    extra || {}
  );
const decode = (binary) => Buffer.from(binary.data, 'base64').toString('utf8');
const withoutTime = (report) => Object.assign({}, report, { generated_at: undefined });

test('workflow parity: sandbox path produces the same report and files as the library', async () => {
  const env = { SANDBOX_MODE: 'true', DRY_RUN: 'true' };
  const run = await runWorkflow({ env: env, helpers: stubHelpers() });
  assert.deepEqual(run.visited, [NAMES.load, NAMES.sandbox, NAMES.fixtures, NAMES.reconcile, NAMES.summary, NAMES.gate, NAMES.skip]);
  const item = run.items[0];
  assert.deepEqual(withoutTime(item.json.report), withoutTime(FIX.expected));
  assert.equal(JSON.parse(decode(item.binary.report_json)).waste.monthly, 33.6);
  assert.equal(decode(item.binary.report_csv), aud.buildCsv(FIX.expected));
  assert.equal(item.json.notify, false);
  assert.ok(item.json.slack_payload.text.indexOf('USD 33.60') !== -1);
});

test('workflow: sandbox mode never touches the network and dry run never notifies', async () => {
  let httpCalls = 0;
  const helpers = stubHelpers({ httpRequest: async () => { httpCalls += 1; throw new Error('network is not allowed'); } });
  const run = await runWorkflow({ env: { SANDBOX_MODE: 'true', DRY_RUN: 'false', SLACK_WEBHOOK_URL: LIVE_ENV.SLACK_WEBHOOK_URL }, helpers: helpers });
  assert.equal(httpCalls, 0);
  assert.equal(run.items[0].json.notify, false);
  const dry = await runWorkflow({ env: Object.assign({}, LIVE_ENV, { SANDBOX_MODE: 'false', DRY_RUN: 'true' }), helpers: stubHelpers({ httpRequest: makeN8nHttp(makeFakeApis()) }) });
  assert.equal(dry.items[0].json.notify, false);
  assert.equal(dry.visited[dry.visited.length - 1], NAMES.skip);
});

function makeN8nHttp(fake) {
  return async (opts) => {
    const form = opts.body && /x-www-form-urlencoded/.test(opts.headers['Content-Type'] || '') ? Object.fromEntries(new URLSearchParams(opts.body)) : undefined;
    const res = await fake.request({ method: opts.method, url: opts.url, headers: opts.headers, form: form });
    return { statusCode: res.status, headers: res.headers, body: JSON.stringify(res.body) };
  };
}

test('workflow parity: live path (fake APIs) matches the library and reaches the Slack node', async () => {
  const fake = makeFakeApis();
  const run = await runWorkflow({ env: LIVE_ENV, helpers: stubHelpers({ httpRequest: makeN8nHttp(fake) }) });
  assert.deepEqual(run.visited, [NAMES.load, NAMES.sandbox, NAMES.google, NAMES.m365, NAMES.sequencers, NAMES.reconcile, NAMES.summary, NAMES.gate, NAMES.slack]);
  const item = run.items[0];
  assert.equal(item.json.notify, true);
  assert.deepEqual(item.json.report.findings, FIX.expected.findings);
  assert.deepEqual(item.json.report.waste, FIX.expected.waste);
  assert.equal(item.json.report.mode.data_source, 'live');
  const text = JSON.stringify(item.json) + decode(item.binary.report_json) + decode(item.binary.report_csv);
  SECRET_VALUES.concat([LIVE_ENV.SLACK_WEBHOOK_URL]).forEach((s) => assert.ok(text.indexOf(s) === -1, 'leaked ' + s.slice(0, 8)));
  assert.equal(fake.calls.filter((c) => c.method !== 'GET' && !/token/.test(c.path)).length, 0);
});

test('workflow: unconfigured providers are skipped, incomplete coverage stops the run', async () => {
  const googleAndSmartlead = Object.assign({}, LIVE_ENV, { M365_TENANT_ID: '', INSTANTLY_API_KEY: '' });
  const run = await runWorkflow({ env: googleAndSmartlead, helpers: stubHelpers({ httpRequest: makeN8nHttp(makeFakeApis()) }) });
  assert.deepEqual(run.items[0].json.report.counts.m365_users, 0);
  assert.ok(run.items[0].json.report.counts.google_users > 0);
  await assert.rejects(runWorkflow({ env: { SANDBOX_MODE: 'false', SMARTLEAD_API_KEY: LIVE_ENV.SMARTLEAD_API_KEY }, helpers: stubHelpers() }), /directory/);
});

test('workflow: configuration errors surface as node failures', async () => {
  await assert.rejects(runWorkflow({ env: { PRICING_JSON: '{nope' }, helpers: stubHelpers() }), /PRICING_JSON/);
  await assert.rejects(runWorkflow({ env: { PRICING_JSON: JSON.stringify({ currency: 'USD' }) }, helpers: stubHelpers() }), /Configuration error/);
  const override = await runWorkflow({ env: { PRICING_JSON: JSON.stringify({ currency: 'USD', google_workspace_seat_monthly: 10, m365_seat_monthly: 10 }) }, helpers: stubHelpers() });
  assert.equal(override.items[0].json.report.waste.monthly, 50);
});

// ---------------------------------------------------------------------------
// Local runner
// ---------------------------------------------------------------------------

test('run-local: DRY_RUN=true writes nothing, DRY_RUN=false writes the reports, live mode without credentials fails safely', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'zzz-test-auditor-'));
  try {
    const run = (env) => spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'run-local.js')], { env: Object.assign({ PATH: process.env.PATH }, env), encoding: 'utf8', cwd: ROOT });
    const dry = run({ OUTPUT_DIR: dir, SANDBOX_MODE: 'true', DRY_RUN: 'true' });
    assert.equal(dry.status, 0, dry.stderr);
    assert.match(dry.stdout, /USD 33\.60 per month/);
    assert.match(dry.stdout, /no files written/);
    assert.deepEqual(fs.readdirSync(dir), []);
    const wet = run({ OUTPUT_DIR: dir, SANDBOX_MODE: 'true', DRY_RUN: 'false' });
    assert.equal(wet.status, 0, wet.stderr);
    assert.deepEqual(fs.readdirSync(dir).sort(), ['audit-report.csv', 'audit-report.json']);
    assert.equal(JSON.parse(fs.readFileSync(path.join(dir, 'audit-report.json'), 'utf8')).waste.annual, 403.2);
    const live = run({ SANDBOX_MODE: 'false' });
    assert.equal(live.status, 1);
    assert.match(live.stderr, /directory/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Repository hygiene and documentation
// ---------------------------------------------------------------------------

function walk(dir, out) {
  fs.readdirSync(dir, { withFileTypes: true }).forEach((e) => {
    if (e.name === 'node_modules' || e.name === '.git') return;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else out.push(p);
  });
  return out;
}

const RESERVED_DOMAIN = /(^|\.)example\.(?:com|org|net)$|\.example$/;
const AUTHOR_URLS = ['https://dhrobinsystems.com', 'https://github.com/dhrobinsystems', 'https://linkedin.com/in/dhrobin'];
const EM_DASH = String.fromCharCode(0x2014);
const BANNED_HALVES = [['meti', 'culous'], ['tele', 'metry'], ['firmo', 'graphic'], ['corpo', 'rate'], ['cri', 'tical'], ['guess', 'work'], ['ga', 'uge']];
const BANNED = new RegExp('\\b(?:' + BANNED_HALVES.map((h) => h.join('')).join('|') + ')\\w*\\b', 'i');

test('hygiene: only reserved domains, documentation IPs, and no secrets or instance metadata anywhere', () => {
  const files = walk(ROOT, []).filter((f) => !/(^|\/)\.env$/.test(f) && path.basename(f) !== '.DS_Store');
  assert.ok(files.length >= 18);
  files.forEach((f) => {
    const rel = path.relative(ROOT, f);
    const text = fs.readFileSync(f, 'utf8');

    (text.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || []).forEach((m) => {
      assert.ok(RESERVED_DOMAIN.test(m.slice(m.lastIndexOf('@') + 1).toLowerCase()), rel + ' contains a non-reserved email: ' + m);
    });
    (text.match(/https?:\/\/[^\s"'`)<>\],\\]+/gi) || []).forEach((u) => {
      const host = u.replace(/^https?:\/\//i, '').split(/[/:?#]/)[0].toLowerCase();
      const authorLink = (rel === 'README.md' || rel === path.join('test', 'auditor.test.js')) && AUTHOR_URLS.indexOf(u.replace(/[.)]+$/, '')) !== -1;
      assert.ok(RESERVED_DOMAIN.test(host) || ALLOWED_HOSTS.has(host) || authorLink, rel + ' references an unexpected host: ' + u);
    });
    (text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g) || []).forEach((ip) => {
      assert.ok(/^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/.test(ip), rel + ' contains a non-documentation IP: ' + ip);
    });
    assert.ok(!/Bearer\s+[A-Za-z0-9._~+/=-]{16,}/.test(text), rel + ' contains a bearer token');
    assert.ok(!/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/.test(text), rel + ' contains a JWT');
    assert.ok(!/\bsk-[A-Za-z0-9_-]{16,}/.test(text), rel + ' contains an sk- key');
    assert.ok(!/-----BEGIN [A-Z ]*PRIVATE KEY-----\s*[A-Za-z0-9+/=]{20,}/.test(text), rel + ' contains a private key');
    assert.ok(!/\b[A-Fa-f0-9]{32,}\b/.test(text), rel + ' contains a long hex string');
    assert.ok(!/hooks\.slack\.com\/services\/[A-Za-z0-9]/.test(text), rel + ' contains a Slack webhook URL');
    assert.ok(!/instance(?:Id)\b/.test(text) && !/webhook(?:Id)\b/.test(text), rel + ' contains n8n instance metadata');
    assert.ok(text.indexOf(EM_DASH) === -1, rel + ' contains an em-dash');
    assert.ok(!BANNED.test(text), rel + ' contains a banned word: ' + (text.match(BANNED) || [])[0]);
  });
});

test('hygiene: fixtures and config use reserved domains and zzz_TEST_ identifiers', () => {
  FIX.google.users.forEach((u) => assert.match(u.id, /^zzz_TEST_/));
  FIX.m365.value.forEach((u) => assert.match(u.id, /^zzz_TEST_/));
  FIX.seq.smartlead.forEach((m) => assert.match(m.id, /^zzz_TEST_/));
  const addresses = JSON.stringify([FIX, SOURCES]).match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) || [];
  assert.ok(addresses.length > 40);
  addresses.forEach((a) => assert.ok(RESERVED_DOMAIN.test(a.slice(a.lastIndexOf('@') + 1).toLowerCase()), a));
});

test('docs: verbatim disclaimer block, links, style, and footer', () => {
  const block = readText('DISCLAIMER.md').slice(readText('DISCLAIMER.md').indexOf('## Disclaimer'));
  assert.ok(block.startsWith('## Disclaimer\n\nThis software and workflow template are provided by dhRobin Systems ("the Author")'));
  assert.ok(block.trimEnd().endsWith('MIT © 2026 dhRobin Systems'));
  ['Read-Only Audit Design', 'No Financial or Legal Guarantee', 'Credential & Tenant Security', 'Limitation of Liability'].forEach((h) => assert.ok(block.indexOf('**' + h + ':**') !== -1, h));
  const readme = readText('README.md');
  assert.ok(readme.indexOf(block.trimEnd()) !== -1, 'README must contain the verbatim disclaimer block');
  AUTHOR_URLS.forEach((u) => assert.ok(readme.indexOf(u) !== -1, u));
  assert.ok(readme.indexOf('Architect: DH Robin') !== -1);
  assert.ok(readme.indexOf('Disclaimer & Liability Limitation') !== -1);
  assert.ok(readme.lastIndexOf('## License') > readme.indexOf('## Disclaimer\n'));
  assert.ok(readme.trim().endsWith('MIT \u00A9 2026 dhRobin Systems \u00B7 Provided as-is, see the disclaimer.'));
  ['admin.directory.user.readonly', 'User.Read.All', 'SANDBOX_MODE', 'DRY_RUN'].forEach((s) => assert.ok(readme.indexOf(s) !== -1, s));
});

test('docs: every environment variable is documented in .env.example', () => {
  const envText = readText('.env.example');
  aud.ENV_VARS.forEach((name) => {
    if (name === 'PRICING_JSON' || name === 'PROTECTED_ACCOUNTS_JSON' || name === 'GOOGLE_CUSTOMER_ID') {
      assert.ok(new RegExp('^#? ?' + name + '=', 'm').test(envText), name);
    } else {
      assert.ok(new RegExp('^' + name + '=', 'm').test(envText), name);
    }
  });
  const env = aud.parseEnvFile(envText);
  assert.equal(env.SANDBOX_MODE, 'true');
  assert.equal(env.DRY_RUN, 'true');
  Object.keys(env).filter((k) => /KEY|SECRET|TOKEN|_B64|WEBHOOK|TENANT_ID|CLIENT_ID|SUBJECT/.test(k)).forEach((k) => assert.ok(aud.isPlaceholder(env[k]), k + ' must hold a placeholder'));
  assert.equal(cfgFrom(env).errors.length, 0);
});

test('docs: package.json, LICENSE, and .gitignore follow the spec', () => {
  const pkg = readJson('package.json');
  assert.equal(pkg.scripts.test, 'node --test');
  assert.equal(pkg.scripts['check:workflow'], 'node scripts/validate-workflow.js');
  assert.ok(!pkg.dependencies && !pkg.devDependencies);
  assert.match(pkg.engines.node, />=20/);
  assert.ok(readText('LICENSE').startsWith('MIT License\n\nCopyright (c) 2026 dhRobin Systems\n\nPermission is hereby granted'));
  const lines = readText('.gitignore').split('\n');
  ['.env', '.env.*', 'config/*.local.json', 'node_modules/', 'output/*.csv', 'output/*.json'].forEach((l) => assert.ok(lines.indexOf(l) !== -1, l));
});
