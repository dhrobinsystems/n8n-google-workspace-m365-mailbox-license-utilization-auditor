'use strict';

/*
 * Reconciliation engine for n8n-google-workspace-m365-mailbox-license-utilization-auditor.
 *
 * Pure functions only: no network access and no file system access. The same file is embedded
 * into the n8n Code nodes by scripts/build-workflow.js, so the workflow and the local tools make
 * identical decisions.
 *
 * Read-only by design: nothing in this module suspends, deletes, or unassigns anything.
 */

const PLACEHOLDER_PREFIX = 'replace_with';
const SYSTEM_ALIAS_RE = /\.(?:test-google-a\.com|onmicrosoft\.com)$/i;
const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// Every environment variable the workflow or the local tools may read.
const ENV_VARS = [
  'DRY_RUN',
  'SANDBOX_MODE',
  'GOOGLE_SERVICE_ACCOUNT_JSON_B64',
  'GOOGLE_ADMIN_SUBJECT',
  'GOOGLE_CUSTOMER_ID',
  'M365_TENANT_ID',
  'M365_CLIENT_ID',
  'M365_CLIENT_SECRET',
  'SMARTLEAD_API_KEY',
  'INSTANTLY_API_KEY',
  'SLACK_WEBHOOK_URL',
  'SLACK_INCLUDE_ADDRESSES',
  'GOOGLE_SEAT_COST_MONTHLY',
  'M365_SEAT_COST_MONTHLY',
  'CURRENCY',
  'NORMALIZE_STRIP_PLUS',
  'NORMALIZE_IGNORE_DOTS',
  'MANAGED_DOMAINS',
  'PROTECT_GOOGLE_ADMINS',
  'PRICING_JSON',
  'PROTECTED_ACCOUNTS_JSON',
  'PRICING_PATH',
  'PROTECTED_ACCOUNTS_PATH',
  'OUTPUT_DIR'
];

const REASONS = {
  unused: ['not_in_sequencer', 'sequencer_mailbox_inactive'],
  orphanMailbox: [
    'not_found_in_directory',
    'directory_user_suspended',
    'directory_user_archived',
    'directory_user_disabled',
    'directory_user_unlicensed',
    'directory_user_no_mailbox'
  ],
  orphanAlias: ['unused_seat', 'deprovisioned_seat']
};

// ---------------------------------------------------------------------------
// Small parsers
// ---------------------------------------------------------------------------

function parseList(value) {
  if (Array.isArray(value)) return value.map((v) => String(v).trim()).filter(Boolean);
  if (value === undefined || value === null) return [];
  return String(value).split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
}

// Unset or unparseable values return the supplied default. Callers pass the SAFE default.
function parseBool(value, fallback) {
  if (value === undefined || value === null || String(value).trim() === '') return fallback;
  const v = String(value).trim().toLowerCase();
  if (v === 'true' || v === '1' || v === 'yes' || v === 'on') return true;
  if (v === 'false' || v === '0' || v === 'no' || v === 'off') return false;
  return fallback;
}

function isPlaceholder(value) {
  return String(value === undefined || value === null ? '' : value).trim().toLowerCase().indexOf(PLACEHOLDER_PREFIX) === 0;
}

// Returns the trimmed value, or '' when the variable is unset or still holds a placeholder.
function envValue(env, name) {
  const v = env && env[name] !== undefined && env[name] !== null ? String(env[name]).trim() : '';
  return isPlaceholder(v) ? '' : v;
}

function parseEnvFile(text) {
  const out = {};
  String(text).split(/\r?\n/).forEach((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.charAt(0) === '#') return;
    const eq = trimmed.indexOf('=');
    if (eq < 1) return;
    const key = trimmed.slice(0, eq).trim();
    let value = trimmed.slice(eq + 1).trim();
    if (value.length >= 2) {
      const q = value.charAt(0);
      if ((q === '"' || q === "'") && value.charAt(value.length - 1) === q) value = value.slice(1, -1);
    }
    out[key] = value;
  });
  return out;
}

// ---------------------------------------------------------------------------
// Redaction and logging
// ---------------------------------------------------------------------------

const REDACTIONS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]'],
  [/Bearer\s+[A-Za-z0-9._~+\/=-]+/gi, 'Bearer [REDACTED]'],
  [/https:\/\/hooks\.slack\.com\/[^\s"'<>]+/gi, '[REDACTED_WEBHOOK_URL]'],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?/g, '[REDACTED_JWT]'],
  [/\b(api_key|apikey|api-key|key|token|access_token|client_secret|assertion|secret)=([^&\s"'#]+)/gi, '$1=[REDACTED]'],
  [/\bsk-[A-Za-z0-9_-]{8,}/g, '[REDACTED_KEY]'],
  [/[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g, '[REDACTED_EMAIL]']
];

/*
 * Masks bearer tokens, API keys in query strings, JWTs, private key blocks, Slack webhook URLs,
 * and email addresses. Pass literal secrets (for example the configured API keys) in `secrets`
 * to mask them as well.
 */
function redact(value, secrets) {
  let text;
  if (value instanceof Error) text = value.name + ': ' + value.message;
  else if (typeof value === 'string') text = value;
  else {
    try {
      text = JSON.stringify(value);
    } catch (e) {
      text = String(value);
    }
  }
  if (typeof text !== 'string') text = '';
  (secrets || []).forEach((s) => {
    if (typeof s === 'string' && s.length >= 6) text = text.split(s).join('[REDACTED]');
  });
  REDACTIONS.forEach((pair) => {
    text = text.replace(pair[0], pair[1]);
  });
  return text;
}

function createLogger(options) {
  const opts = options || {};
  const secrets = opts.secrets || [];
  const sink = opts.sink || ((line) => process.stderr.write(line + '\n'));
  const order = { debug: 10, info: 20, warn: 30, error: 40 };
  const threshold = order[opts.level || 'info'] || 20;
  function make(level) {
    return function () {
      if (order[level] < threshold) return;
      const text = Array.prototype.slice.call(arguments).map((a) => redact(a, secrets)).join(' ');
      sink('[' + level + '] ' + text);
    };
  }
  return { debug: make('debug'), info: make('info'), warn: make('warn'), error: make('error') };
}

// ---------------------------------------------------------------------------
// Address normalization
// ---------------------------------------------------------------------------

/*
 * Lowercases and trims an address and builds a match key.
 *   stripPlus : drop "+tag" from the local part (default true)
 *   ignoreDots: drop dots from the local part (default false, enable for Gmail-style routing)
 * Returns { display, key } or null when the value is not an address.
 */
function normalizeEmail(raw, options) {
  const o = options || {};
  const display = String(raw === undefined || raw === null ? '' : raw)
    .trim()
    .toLowerCase()
    .replace(/^mailto:/, '')
    .replace(/^[<"']+|[>"']+$/g, '')
    .trim();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(display)) return null;
  const at = display.lastIndexOf('@');
  const domain = display.slice(at + 1);
  if (!DOMAIN_RE.test(domain)) return null;
  let local = display.slice(0, at);
  if (o.stripPlus !== false) {
    const plus = local.indexOf('+');
    if (plus > 0) local = local.slice(0, plus);
  }
  if (o.ignoreDots === true) local = local.replace(/\./g, '');
  if (!local) return null;
  return { display: display, key: local + '@' + domain };
}

function domainOf(address) {
  return address.slice(address.lastIndexOf('@') + 1);
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

function toCents(value) {
  return Math.round(Number(value) * 100);
}

function priceCents(envRaw, fileRaw, label, errors) {
  const raw = envRaw !== undefined && String(envRaw).trim() !== '' && !isPlaceholder(envRaw) ? envRaw : fileRaw;
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    errors.push(label + ' seat price is missing (set it in config/pricing.example.json or the environment)');
    return 0;
  }
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0 || n > 100000) {
    errors.push(label + ' seat price must be a number between 0 and 100000');
    return 0;
  }
  return toCents(n);
}

/*
 * Builds the run configuration from environment variables plus optional JSON sources
 * ({ pricing, protected }). The result never contains credentials, only booleans such as
 * slack.hasWebhook, so it is safe to log and to pass between n8n nodes.
 *
 * Safe defaults: DRY_RUN=true and SANDBOX_MODE=true.
 *   SANDBOX_MODE=true  : audit synthetic fixtures, no network access at all
 *   SANDBOX_MODE=false : read-only API calls against the live tenants
 *   DRY_RUN=true       : never send notifications and never write report files
 */
function buildConfig(env, sources) {
  const e = env || {};
  const src = sources || {};
  const errors = [];
  const warnings = [];

  const sandbox = parseBool(e.SANDBOX_MODE, true);
  const dryRun = parseBool(e.DRY_RUN, true);

  const pricingSrc = src.pricing || {};
  const currency = String(envValue(e, 'CURRENCY') || pricingSrc.currency || 'USD').toUpperCase();
  if (!/^[A-Z]{3}$/.test(currency)) errors.push('CURRENCY must be a three letter code');
  const googleCents = priceCents(e.GOOGLE_SEAT_COST_MONTHLY, pricingSrc.google_workspace_seat_monthly, 'Google Workspace', errors);
  const m365Cents = priceCents(e.M365_SEAT_COST_MONTHLY, pricingSrc.m365_seat_monthly, 'Microsoft 365', errors);

  const prot = src.protected || {};
  const patterns = parseList(prot.protected_patterns);
  patterns.forEach((p, i) => {
    try {
      new RegExp(p, 'i');
    } catch (err) {
      errors.push('protected_patterns[' + i + '] is not a valid regular expression');
    }
  });

  const managedDomains = [];
  parseList(e.MANAGED_DOMAINS).forEach((d) => {
    const v = d.toLowerCase().replace(/\.$/, '');
    if (DOMAIN_RE.test(v)) managedDomains.push(v);
    else warnings.push('Ignored an invalid MANAGED_DOMAINS entry');
  });

  const normalization = {
    stripPlus: parseBool(e.NORMALIZE_STRIP_PLUS, true),
    ignoreDots: parseBool(e.NORMALIZE_IGNORE_DOTS, false)
  };

  const protectedAddresses = [];
  parseList(prot.protected_addresses).forEach((a) => {
    const n = normalizeEmail(a, normalization);
    if (n) protectedAddresses.push(n.display);
    else warnings.push('Ignored an invalid protected address');
  });

  return {
    dryRun: dryRun,
    sandbox: sandbox,
    allowNotify: !dryRun && !sandbox,
    normalization: normalization,
    managedDomains: managedDomains,
    pricing: { currency: currency, googleMonthlyCents: googleCents, m365MonthlyCents: m365Cents },
    protected: {
      addresses: protectedAddresses,
      patterns: patterns,
      protectGoogleAdmins: parseBool(e.PROTECT_GOOGLE_ADMINS, prot.protect_google_admins !== false)
    },
    slack: {
      hasWebhook: Boolean(envValue(e, 'SLACK_WEBHOOK_URL')),
      includeAddresses: parseBool(e.SLACK_INCLUDE_ADDRESSES, false)
    },
    errors: errors,
    warnings: warnings
  };
}

// ---------------------------------------------------------------------------
// Directory and sequencer normalization
// ---------------------------------------------------------------------------

function collectAliases(rawList, primary, options) {
  const out = new Map();
  rawList.forEach((a) => {
    const n = normalizeEmail(a, options);
    if (!n || SYSTEM_ALIAS_RE.test(n.display) || n.key === primary.key) return;
    if (!out.has(n.key)) out.set(n.key, n);
  });
  return Array.from(out.values());
}

// Google Admin SDK users.list items -> accounts. Archived and suspended users are not seats.
function normalizeGoogleUsers(raw, options) {
  const accounts = [];
  const warnings = [];
  (raw || []).forEach((u) => {
    const primary = normalizeEmail(u.primaryEmail, options);
    if (!primary) {
      warnings.push('Skipped a Google Workspace user with an invalid primary address');
      return;
    }
    accounts.push({
      provider: 'google',
      id: String(u.id === undefined ? '' : u.id),
      primary: primary,
      aliases: collectAliases([].concat(u.aliases || [], u.nonEditableAliases || []), primary, options),
      state: u.suspended ? 'suspended' : u.archived ? 'archived' : 'active',
      mailbox: u.isMailboxSetup !== false,
      admin: Boolean(u.isAdmin || u.isDelegatedAdmin)
    });
  });
  return { accounts: accounts, warnings: warnings };
}

// Microsoft Graph /users items -> accounts. Guests are skipped. Licensed means assignedLicenses is not empty.
function normalizeM365Users(raw, options) {
  const accounts = [];
  const warnings = [];
  let guestsSkipped = 0;
  (raw || []).forEach((u) => {
    if (String(u.userType || '').toLowerCase() === 'guest') {
      guestsSkipped += 1;
      return;
    }
    const smtp = (u.proxyAddresses || []).filter((p) => /^smtp:/i.test(String(p)));
    const primarySmtp = smtp.find((p) => String(p).indexOf('SMTP:') === 0);
    const primary =
      normalizeEmail(primarySmtp ? String(primarySmtp).slice(5) : '', options) ||
      normalizeEmail(u.mail, options) ||
      normalizeEmail(u.userPrincipalName, options);
    if (!primary) {
      warnings.push('Skipped a Microsoft 365 user with no usable address');
      return;
    }
    const aliasRaw = smtp.map((p) => String(p).slice(5));
    if (u.mail) aliasRaw.push(u.mail);
    const licensed = Array.isArray(u.assignedLicenses) && u.assignedLicenses.length > 0;
    accounts.push({
      provider: 'm365',
      id: String(u.id === undefined ? '' : u.id),
      primary: primary,
      aliases: collectAliases(aliasRaw, primary, options),
      state: u.accountEnabled === false ? 'disabled' : licensed ? 'active' : 'unlicensed',
      mailbox: Boolean(u.mail) || smtp.length > 0,
      admin: false
    });
  });
  return { accounts: accounts, warnings: warnings, guestsSkipped: guestsSkipped };
}

function mailboxEntry(platform, id, email, status, options) {
  const n = normalizeEmail(email, options);
  if (!n) return null;
  return { platform: platform, id: String(id === undefined || id === null ? n.display : id), email: n, status: status, active: status === 'active' };
}

// Smartlead /email-accounts items. A mailbox is active when SMTP and IMAP checks are not failing.
function normalizeSmartleadMailboxes(raw, options) {
  const out = [];
  let skipped = 0;
  (raw || []).forEach((m) => {
    let status = 'active';
    if (m.is_disabled === true) status = 'paused';
    else if (m.is_smtp_success === false || m.is_imap_success === false) status = 'error';
    const entry = mailboxEntry('smartlead', m.id, m.from_email || m.email, status, options);
    if (entry) out.push(entry);
    else skipped += 1;
  });
  return { mailboxes: out, skipped: skipped };
}

// Instantly v2 /accounts items. status 1 is active, 2 is paused, negative values are connection or sending errors.
function normalizeInstantlyMailboxes(raw, options) {
  const out = [];
  let skipped = 0;
  (raw || []).forEach((m) => {
    const code = Number(m.status);
    const status = code === 1 ? 'active' : code === 2 ? 'paused' : code < 0 ? 'error' : 'unknown';
    const entry = mailboxEntry('instantly', m.id || m.email, m.email, status, options);
    if (entry) out.push(entry);
    else skipped += 1;
  });
  return { mailboxes: out, skipped: skipped };
}

// Splits the fixture files into the raw API arrays used by the workflow and the tests.
function inputsFromFixtures(google, m365, sequencer) {
  const seq = sequencer || {};
  return {
    google: (google && google.users) || [],
    m365: (m365 && m365.value) || [],
    smartlead: seq.smartlead || [],
    instantly: (seq.instantly && seq.instantly.items) || [],
    source: 'fixture'
  };
}

// ---------------------------------------------------------------------------
// Reconciliation
// ---------------------------------------------------------------------------

function compilePatterns(list) {
  return (list || []).map((p) => new RegExp(p, 'i'));
}

function protectedBy(account, prot) {
  const addrs = [account.primary].concat(account.aliases);
  if (addrs.some((a) => prot.addressKeys.has(a.key))) return 'address';
  if (prot.patterns.some((re) => addrs.some((a) => re.test(a.display)))) return 'pattern';
  if (prot.googleAdmins && account.provider === 'google' && account.admin) return 'google_admin';
  return '';
}

function byText(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

const ORPHAN_REASON_BY_STATE = {
  suspended: 'directory_user_suspended',
  archived: 'directory_user_archived',
  disabled: 'directory_user_disabled',
  unlicensed: 'directory_user_unlicensed'
};

/*
 * accounts : normalized directory accounts (Google and Microsoft 365)
 * mailboxes: normalized sequencer mailboxes (Smartlead and Instantly)
 *
 * Unused paid seat       : active, licensed, mailbox-enabled account with no ACTIVE sequencer mailbox
 *                          on its primary address or any alias (protected accounts are excluded)
 * Orphaned mailbox       : sequencer mailbox with no valid seat behind it
 * Orphaned alias         : alias of an unused seat, or alias of a suspended, archived, or disabled account
 */
function reconcile(accounts, mailboxes, config) {
  const prot = {
    addressKeys: new Set(
      config.protected.addresses.map((a) => normalizeEmail(a, config.normalization)).filter(Boolean).map((n) => n.key)
    ),
    patterns: compilePatterns(config.protected.patterns),
    googleAdmins: config.protected.protectGoogleAdmins
  };

  const index = new Map();
  accounts.forEach((account) => {
    [account.primary].concat(account.aliases).forEach((addr) => {
      if (!index.has(addr.key)) index.set(addr.key, []);
      index.get(addr.key).push(account);
    });
  });

  const mailboxesByKey = new Map();
  mailboxes.forEach((m) => {
    if (!mailboxesByKey.has(m.email.key)) mailboxesByKey.set(m.email.key, []);
    mailboxesByKey.get(m.email.key).push(m);
  });

  const managed = new Set(config.managedDomains);
  if (!managed.size) {
    accounts.forEach((account) => {
      [account.primary].concat(account.aliases).forEach((addr) => managed.add(domainOf(addr.display)));
    });
  }

  const isSeat = (account) => account.state === 'active' && account.mailbox;
  const perCost = (provider) => (provider === 'google' ? config.pricing.googleMonthlyCents : config.pricing.m365MonthlyCents);

  const unusedSeats = [];
  const orphanAliases = [];
  const protectedExcluded = [];
  const seatsInUse = { google: 0, m365: 0 };
  const seatsTotal = { google: 0, m365: 0 };

  accounts.forEach((account) => {
    const addrs = [account.primary].concat(account.aliases);
    if (isSeat(account)) {
      seatsTotal[account.provider] += 1;
      const matches = [];
      addrs.forEach((addr) => (mailboxesByKey.get(addr.key) || []).forEach((m) => matches.push(m)));
      if (matches.some((m) => m.active)) {
        seatsInUse[account.provider] += 1;
        return;
      }
      const reason = matches.length ? 'sequencer_mailbox_inactive' : 'not_in_sequencer';
      const guard = protectedBy(account, prot);
      if (guard) {
        protectedExcluded.push({ provider: account.provider, address: account.primary.display, protected_by: guard, reason: reason });
        return;
      }
      unusedSeats.push({
        category: 'unused_paid_seat',
        provider: account.provider,
        account_id: account.id,
        address: account.primary.display,
        aliases: account.aliases.map((a) => a.display).sort(),
        reason: reason,
        sequencer_matches: matches
          .map((m) => ({ platform: m.platform, status: m.status }))
          .sort((a, b) => byText(a.platform + a.status, b.platform + b.status)),
        monthly_cost_cents: perCost(account.provider)
      });
      account.aliases.forEach((alias) => {
        orphanAliases.push({
          category: 'orphaned_alias',
          provider: account.provider,
          alias: alias.display,
          primary_address: account.primary.display,
          reason: 'unused_seat',
          in_sequencer: (mailboxesByKey.get(alias.key) || []).length > 0
        });
      });
      return;
    }
    if (account.state === 'suspended' || account.state === 'archived' || account.state === 'disabled') {
      account.aliases.forEach((alias) => {
        orphanAliases.push({
          category: 'orphaned_alias',
          provider: account.provider,
          alias: alias.display,
          primary_address: account.primary.display,
          reason: 'deprovisioned_seat',
          in_sequencer: (mailboxesByKey.get(alias.key) || []).length > 0
        });
      });
    }
  });

  const orphanMailboxes = [];
  const outOfScope = [];
  mailboxes.forEach((m) => {
    const matches = index.get(m.email.key) || [];
    if (matches.some(isSeat)) return;
    if (!matches.length) {
      if (managed.has(domainOf(m.email.display))) {
        orphanMailboxes.push({
          category: 'orphaned_sequencer_mailbox',
          platform: m.platform,
          mailbox_id: m.id,
          address: m.email.display,
          reason: 'not_found_in_directory',
          platform_status: m.status,
          directory_provider: '',
          directory_address: ''
        });
      } else {
        outOfScope.push({ platform: m.platform, address: m.email.display, platform_status: m.status });
      }
      return;
    }
    const account = matches[0];
    orphanMailboxes.push({
      category: 'orphaned_sequencer_mailbox',
      platform: m.platform,
      mailbox_id: m.id,
      address: m.email.display,
      reason: ORPHAN_REASON_BY_STATE[account.state] || 'directory_user_no_mailbox',
      platform_status: m.status,
      directory_provider: account.provider,
      directory_address: account.primary.display
    });
  });

  unusedSeats.sort((a, b) => byText(a.provider + a.address, b.provider + b.address));
  orphanAliases.sort((a, b) => byText(a.provider + a.alias, b.provider + b.alias));
  orphanMailboxes.sort((a, b) => byText(a.platform + a.address, b.platform + b.address));
  outOfScope.sort((a, b) => byText(a.platform + a.address, b.platform + b.address));
  protectedExcluded.sort((a, b) => byText(a.provider + a.address, b.provider + b.address));

  return {
    unusedSeats: unusedSeats,
    orphanAliases: orphanAliases,
    orphanMailboxes: orphanMailboxes,
    outOfScope: outOfScope,
    protectedExcluded: protectedExcluded,
    seatsInUse: seatsInUse,
    seatsTotal: seatsTotal
  };
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

function cents(n) {
  return Math.round(n) / 100;
}

function percent(part, whole) {
  return whole ? Math.round((part / whole) * 1000) / 10 : 0;
}

function countState(accounts, provider, state) {
  return accounts.filter((a) => a.provider === provider && a.state === state).length;
}

function buildReport(parts, config, nowIso) {
  const { accounts, mailboxes, result, warnings, source, guestsSkipped } = parts;
  const googleUnused = result.unusedSeats.filter((s) => s.provider === 'google');
  const m365Unused = result.unusedSeats.filter((s) => s.provider === 'm365');
  const googleCents = googleUnused.length * config.pricing.googleMonthlyCents;
  const m365Cents = m365Unused.length * config.pricing.m365MonthlyCents;
  const monthlyCents = googleCents + m365Cents;
  const sequencerBy = (p) => mailboxes.filter((m) => m.platform === p).length;

  const findings = {
    unused_paid_seats: result.unusedSeats.map((s) =>
      Object.assign({}, s, { monthly_cost: cents(s.monthly_cost_cents), monthly_cost_cents: undefined })
    ),
    orphaned_sequencer_mailboxes: result.orphanMailboxes,
    orphaned_aliases: result.orphanAliases
  };
  findings.unused_paid_seats.forEach((s) => {
    delete s.monthly_cost_cents;
  });

  return {
    generated_at: nowIso,
    mode: { dry_run: config.dryRun, sandbox: config.sandbox, data_source: source || 'unknown' },
    pricing: {
      currency: config.pricing.currency,
      google_workspace_seat_monthly: cents(config.pricing.googleMonthlyCents),
      m365_seat_monthly: cents(config.pricing.m365MonthlyCents)
    },
    counts: {
      google_users: accounts.filter((a) => a.provider === 'google').length,
      google_seats: result.seatsTotal.google,
      google_seats_in_use: result.seatsInUse.google,
      google_suspended_users: countState(accounts, 'google', 'suspended'),
      google_archived_users: countState(accounts, 'google', 'archived'),
      m365_users: accounts.filter((a) => a.provider === 'm365').length,
      m365_seats: result.seatsTotal.m365,
      m365_seats_in_use: result.seatsInUse.m365,
      m365_disabled_users: countState(accounts, 'm365', 'disabled'),
      m365_unlicensed_users: countState(accounts, 'm365', 'unlicensed'),
      m365_guests_skipped: guestsSkipped || 0,
      sequencer_mailboxes: mailboxes.length,
      smartlead_mailboxes: sequencerBy('smartlead'),
      instantly_mailboxes: sequencerBy('instantly'),
      sequencer_mailboxes_active: mailboxes.filter((m) => m.active).length,
      unused_paid_seats: result.unusedSeats.length,
      unused_paid_seats_google: googleUnused.length,
      unused_paid_seats_m365: m365Unused.length,
      orphaned_sequencer_mailboxes: result.orphanMailboxes.length,
      orphaned_aliases: result.orphanAliases.length,
      protected_excluded: result.protectedExcluded.length,
      out_of_scope_sequencer_mailboxes: result.outOfScope.length
    },
    utilization: {
      google_percent: percent(result.seatsInUse.google, result.seatsTotal.google),
      m365_percent: percent(result.seatsInUse.m365, result.seatsTotal.m365)
    },
    waste: {
      currency: config.pricing.currency,
      monthly: cents(monthlyCents),
      annual: cents(monthlyCents * 12),
      by_provider: {
        google: { unused_seats: googleUnused.length, monthly: cents(googleCents), annual: cents(googleCents * 12) },
        m365: { unused_seats: m365Unused.length, monthly: cents(m365Cents), annual: cents(m365Cents * 12) }
      }
    },
    findings: findings,
    protected_excluded: result.protectedExcluded,
    out_of_scope_mailboxes: result.outOfScope,
    warnings: warnings.slice()
  };
}

/*
 * inputs: { google, m365, smartlead, instantly, source }, raw API item arrays (or null when a
 * provider is not configured).
 */
function runAudit(inputs, config, nowIso) {
  const opts = config.normalization;
  const warnings = [];
  const accounts = [];
  const mailboxes = [];
  let guestsSkipped = 0;

  if (inputs.google) {
    const g = normalizeGoogleUsers(inputs.google, opts);
    g.accounts.forEach((a) => accounts.push(a));
    g.warnings.forEach((w) => warnings.push(w));
  }
  if (inputs.m365) {
    const m = normalizeM365Users(inputs.m365, opts);
    m.accounts.forEach((a) => accounts.push(a));
    m.warnings.forEach((w) => warnings.push(w));
    guestsSkipped = m.guestsSkipped;
  }
  [['smartlead', normalizeSmartleadMailboxes], ['instantly', normalizeInstantlyMailboxes]].forEach((pair) => {
    if (!inputs[pair[0]]) return;
    const res = pair[1](inputs[pair[0]], opts);
    res.mailboxes.forEach((m) => mailboxes.push(m));
    if (res.skipped) warnings.push('Skipped ' + res.skipped + ' ' + pair[0] + ' mailbox(es) with an invalid address');
  });
  config.warnings.forEach((w) => warnings.push(w));

  const result = reconcile(accounts, mailboxes, config);
  return buildReport(
    { accounts: accounts, mailboxes: mailboxes, result: result, warnings: warnings, source: inputs.source, guestsSkipped: guestsSkipped },
    config,
    nowIso
  );
}

// ---------------------------------------------------------------------------
// Output builders
// ---------------------------------------------------------------------------

function csvCell(value, guard) {
  if (value === undefined || value === null) return '';
  let v = typeof value === 'string' ? value : String(value);
  if (guard !== false && typeof value === 'string' && /^[=+\-@\t\r]/.test(v)) v = "'" + v;
  if (/[",\r\n]/.test(v) || /^\s|\s$/.test(v)) return '"' + v.replace(/"/g, '""') + '"';
  return v;
}

const CSV_COLUMNS = ['category', 'provider', 'address', 'primary_address', 'reason', 'sequencer_status', 'monthly_cost', 'currency'];

// One row per finding. Spreadsheet formula characters are neutralized in text cells.
function buildCsv(report) {
  const rows = [];
  report.findings.unused_paid_seats.forEach((s) =>
    rows.push({
      category: s.category,
      provider: s.provider,
      address: s.address,
      primary_address: s.address,
      reason: s.reason,
      sequencer_status: s.sequencer_matches.map((m) => m.platform + ':' + m.status).join(' '),
      monthly_cost: s.monthly_cost.toFixed(2),
      currency: report.waste.currency
    })
  );
  report.findings.orphaned_sequencer_mailboxes.forEach((m) =>
    rows.push({
      category: m.category,
      provider: m.platform,
      address: m.address,
      primary_address: m.directory_address,
      reason: m.reason,
      sequencer_status: m.platform_status,
      monthly_cost: '',
      currency: ''
    })
  );
  report.findings.orphaned_aliases.forEach((a) =>
    rows.push({
      category: a.category,
      provider: a.provider,
      address: a.alias,
      primary_address: a.primary_address,
      reason: a.reason,
      sequencer_status: a.in_sequencer ? 'in_sequencer' : '',
      monthly_cost: '',
      currency: ''
    })
  );
  const lines = [CSV_COLUMNS.join(',')];
  rows.forEach((r) => lines.push(CSV_COLUMNS.map((c) => csvCell(r[c])).join(',')));
  return lines.join('\n') + '\n';
}

function money(amount, currency) {
  return currency + ' ' + Number(amount).toFixed(2);
}

function findingsTotal(report) {
  const c = report.counts;
  return c.unused_paid_seats + c.orphaned_sequencer_mailboxes + c.orphaned_aliases;
}

// Counts and cost only by default. Addresses are included only when SLACK_INCLUDE_ADDRESSES=true.
function buildSlackPayload(report, config) {
  const c = report.counts;
  const w = report.waste;
  const lines = [
    '*Mailbox license audit* (' + report.mode.data_source + ' data)',
    'Unused paid seats: ' + c.unused_paid_seats + ' (Google Workspace ' + c.unused_paid_seats_google + ', Microsoft 365 ' + c.unused_paid_seats_m365 + ')',
    'Estimated waste: ' + money(w.monthly, w.currency) + ' per month, ' + money(w.annual, w.currency) + ' per year',
    'Orphaned sequencer mailboxes: ' + c.orphaned_sequencer_mailboxes,
    'Orphaned aliases: ' + c.orphaned_aliases
  ];
  const blocks = [{ type: 'section', text: { type: 'mrkdwn', text: lines.join('\n') } }];
  if (config.slack.includeAddresses) {
    const sample = []
      .concat(report.findings.unused_paid_seats.map((s) => 'seat: ' + s.address))
      .concat(report.findings.orphaned_sequencer_mailboxes.map((m) => 'orphan: ' + m.address))
      .slice(0, 10);
    if (sample.length) blocks.push({ type: 'section', text: { type: 'mrkdwn', text: sample.join('\n') } });
  }
  blocks.push({
    type: 'context',
    elements: [{ type: 'mrkdwn', text: 'Read-only audit. Review the report before changing any license.' }]
  });
  return { text: lines.join('\n').replace(/\*/g, ''), blocks: blocks };
}

// Notifications need DRY_RUN=false, SANDBOX_MODE=false, a configured webhook, and at least one finding.
function shouldNotify(report, config) {
  return Boolean(config.allowNotify && config.slack.hasWebhook && findingsTotal(report) > 0);
}

module.exports = {
  ENV_VARS,
  REASONS,
  parseList,
  parseBool,
  isPlaceholder,
  envValue,
  parseEnvFile,
  redact,
  createLogger,
  normalizeEmail,
  buildConfig,
  normalizeGoogleUsers,
  normalizeM365Users,
  normalizeSmartleadMailboxes,
  normalizeInstantlyMailboxes,
  inputsFromFixtures,
  reconcile,
  buildReport,
  runAudit,
  buildCsv,
  buildSlackPayload,
  shouldNotify,
  findingsTotal
};
