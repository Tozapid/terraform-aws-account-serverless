// The API of the static demo: lambda/app.py as the page sees it, over the
// made-up account of account.js. The rules of the logs, the costs and the
// traffic are those of trail.py, rules.py, combos.py, costs.py and
// traffic.py. The browser keeps only what a visitor changes: the findings
// they acknowledge, the rules and the mails.
(function () {
  "use strict";

  const { site, serve, ApiError, refuse, iso } = window.StaticDemo;
  const { seed } = site;

  const DAY = /^\d{4}-\d{2}-\d{2}$/;
  const PERIOD = /^\d{4}-\d{2}$/;
  const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;
  const PATTERN = /^[\p{L}\p{N}_*?\-./:@|+=,]{1,200}$/u;
  const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
  const TRAIL_DAYS_MAX = 92;
  const COST_DAYS_MAX = 366;
  const BACKFILL_DAYS_MAX = 1830;
  const KEEP_DAYS_MAX = 3650;
  const EVENT_DAYS = 90;
  const EVENTS_PAGE = 200;
  const FINDINGS_PAGE = 100;
  const LIST_LIMIT = 50;
  const USAGE_LIMIT = 40;
  const DENIED_THRESHOLD = 20;
  const LEARN_DAYS = 7;
  const SPIKE_DAYS = 14;
  const SPIKE_MIN_BASELINE = 7;
  const SPIKE_FACTOR = 2;
  const SPIKE_MIN_USD = 0.5;
  const SAVINGS_MIN_USD = 1;
  const REGIONS = ["eu-central-1", "us-east-1"];
  const UNTAGGED = "(untagged)";
  const NO_ERROR = "(none)";
  // The account is made again after this long, so that a page left open gets
  // the calls and the requests of the time passed.
  const REBUILD_MS = 5 * 60000;

  const RULES = {
    root_activity: ["critical", "trail"],
    console_login_no_mfa: ["critical", "trail"],
    trail_tampering: ["critical", "trail"],
    security_off: ["critical", "trail"],
    iam_credentials: ["critical", "trail"],
    iam_admin: ["critical", "trail"],
    public_access: ["critical", "trail"],
    kms_deletion: ["critical", "trail"],
    console_login_failed: ["warning", "trail"],
    open_port: ["warning", "trail"],
    iam_change: ["warning", "trail"],
    account_change: ["warning", "trail"],
    unusual_region: ["warning", "trail"],
    new_principal: ["warning", "trail"],
    new_login_ip: ["warning", "trail"],
    access_denied: ["warning", "trail"],
    insight: ["warning", "trail"],
    budget_exceeded: ["critical", "cost"],
    budget_forecast: ["warning", "cost"],
    cost_spike: ["warning", "cost"],
    new_service: ["warning", "cost"],
    savings: ["warning", "cost"],
  };

  const USERS = [
    { email: "alice@example.com", username: "IdentityCenter_alice@example.com", sso: true, status: "EXTERNAL_PROVIDER", admin: true, mfa: false, prefs: { digest: true, alerts: true } },
    { email: "bob@example.com", status: "CONFIRMED", admin: false, mfa: true, prefs: { digest: true, alerts: false } },
    { email: "carol@example.com", status: "CONFIRMED", admin: false, mfa: false, enabled: false, prefs: { digest: false, alerts: false } },
    { email: "sam@example.com", status: "FORCE_CHANGE_PASSWORD", admin: false, mfa: false, prefs: { digest: true, alerts: true } },
  ];

  // The page has a text of its own for every code.
  const fail = (status, code) => { throw new ApiError(status, code); };
  const now = () => iso(new Date());
  const compare = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const isObject = (value) => Boolean(value) && typeof value === "object" && !Array.isArray(value);
  const add = (counts, key, amount = 1) => counts.set(key, (counts.get(key) || 0) + amount);
  const compact = (item) => Object.fromEntries(Object.entries(item).filter(([, value]) => !(value === null || value === undefined || value === ""
    || (Array.isArray(value) && !value.length) || (isObject(value) && !Object.keys(value).length))));
  const biggest = (counts, limit = LIST_LIMIT) => Object.fromEntries([...counts].sort((a, b) => Math.abs(b[1]) - Math.abs(a[1])).slice(0, limit));
  // Sums to 6 places; lines of zero are left out.
  const round = (value) => Number(value.toFixed(6));
  const rounded = (counts) => Object.fromEntries([...counts].map(([key, value]) => [key, round(value)]).filter(([, value]) => value !== 0));

  // JSON as Python writes it, with sorted keys.
  function dumps(value) {
    if (Array.isArray(value)) return `[${value.map(dumps).join(", ")}]`;
    if (isObject(value)) return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}: ${dumps(value[key])}`).join(", ")}}`;
    return JSON.stringify(value);
  }

  // Rules of a record of CloudTrail --------------------------------------------

  const TRAIL_CHANGES = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "PutInsightSelectors", "DeleteEventDataStore", "StopEventDataStoreIngestion"];
  const SECURITY_OFF = [
    "guardduty:DeleteDetector", "guardduty:DisassociateFromMasterAccount", "guardduty:DisassociateFromAdministratorAccount",
    "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel",
    "securityhub:DisableSecurityHub", "access-analyzer:DeleteAnalyzer",
  ];
  const IAM_CREDENTIALS = ["CreateAccessKey", "CreateUser", "CreateLoginProfile", "UpdateLoginProfile", "DeactivateMFADevice",
    "DeleteVirtualMFADevice", "UploadSSHPublicKey", "CreateServiceSpecificCredential"];
  const ACCOUNT_SOURCES = ["organizations", "account", "billing", "billingconsole", "payments", "tax", "invoicing"];
  const DENIED = ["AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation"];

  const service = (record) => record.eventSource.replace(".amazonaws.com", "");
  const signin = (record) => record.eventName === "ConsoleLogin";
  const write = (record) => record.readOnly !== true && !signin(record);
  const byAws = (record) => record.userIdentity.type === "AWSService" || record.eventType === "AwsServiceEvent";
  const list = (value) => (Array.isArray(value) ? value : [value]);

  // Who: root, an IAM user, role/session of an assumed role, a service.
  function principal({ userIdentity: who }) {
    if (who.type === "Root") return "root";
    if (who.type === "IAMUser") return "user/" + who.userName;
    if (who.type === "AWSService") return "service/" + who.invokedBy;
    return `role/${who.sessionContext.sessionIssuer.userName}/${who.arn.split("/").pop()}`;
  }

  function statements(policy) {
    let found = policy;
    if (typeof found === "string") {
      try {
        found = JSON.parse(decodeURIComponent(found));
      } catch (error) {
        return [];
      }
    }
    return isObject(found) ? list(found.Statement || []) : [];
  }

  function adminPolicy(name, params) {
    if (/^Attach(User|Group|Role)Policy$/.test(name)) return /\/(AdministratorAccess|IAMFullAccess)$/.test(params.policyArn || "");
    if (!/^Put(User|Group|Role)Policy$/.test(name)) return false;
    return statements(params.policyDocument).some((item) => item.Effect === "Allow" && list(item.Action).includes("*") && list(item.Resource).includes("*"));
  }

  // A bucket or a snapshot opened to everyone, or the block of public access
  // taken off.
  function opened(source, name, params) {
    if (source === "s3" && name === "DeleteBucketPublicAccessBlock") return true;
    if (name === "PutBucketPublicAccessBlock") return Object.values(params.PublicAccessBlockConfiguration || {}).includes(false);
    if (source === "s3" && name === "PutBucketPolicy") {
      return statements(params.bucketPolicy).some((item) => item.Effect === "Allow" && !item.Condition
        && (item.Principal === "*" || (isObject(item.Principal) && list(item.Principal.AWS).includes("*"))));
    }
    if (source === "ec2" && /^Modify(Snapshot|Image)Attribute$/.test(name)) return dumps(params).includes('"group": "all"');
    return false;
  }

  function openToAll(params) {
    return (((params.ipPermissions || {}).items) || []).some((item) => {
      const ranges = [...((item.ipRanges || {}).items || []).map((range) => range.cidrIp), ...((item.ipv6Ranges || {}).items || []).map((range) => range.cidrIpv6)];
      if (!ranges.includes("0.0.0.0/0") && !ranges.includes("::/0")) return false;
      return item.ipProtocol === "-1" || item.fromPort === undefined || item.fromPort !== item.toPort || ![80, 443].includes(item.fromPort);
    });
  }

  function check(record) {
    if (byAws(record)) return [];
    const found = [];
    const source = service(record);
    const name = record.eventName;
    if (record.userIdentity.type === "Root") found.push("root_activity");
    if (signin(record)) {
      const result = record.responseElements.ConsoleLogin;
      if (result === "Failure") found.push("console_login_failed");
      else if (record.additionalEventData.MFAUsed === "No" && ["IAMUser", "Root"].includes(record.userIdentity.type)) found.push("console_login_no_mfa");
      return found;
    }
    if (record.errorCode || !write(record)) return found;
    const params = record.requestParameters || {};
    if (source === "cloudtrail" && TRAIL_CHANGES.includes(name)) found.push("trail_tampering");
    if (SECURITY_OFF.includes(`${source}:${name}`) || (source === "guardduty" && name === "UpdateDetector" && params.enable === false)) found.push("security_off");
    if (source === "iam") {
      if (IAM_CREDENTIALS.includes(name) || (name === "UpdateAccessKey" && params.status === "Active")) found.push("iam_credentials");
      else found.push(adminPolicy(name, params) ? "iam_admin" : "iam_change");
    }
    if (opened(source, name, params)) found.push("public_access");
    if (source === "kms" && ["ScheduleKeyDeletion", "DisableKey"].includes(name)) found.push("kms_deletion");
    if (source === "ec2" && name === "AuthorizeSecurityGroupIngress" && openToAll(params)) found.push("open_port");
    if (ACCOUNT_SOURCES.includes(source)) found.push("account_change");
    if (!REGIONS.includes(record.awsRegion)) found.push("unusual_region");
    return found;
  }

  // What the table would hold ----------------------------------------------------

  // An event as the page shows it.
  function shown(record, who) {
    const event = compact({
      sk: `${record.eventTime}#${record.eventID}`,
      time: record.eventTime,
      id: record.eventID,
      name: record.eventName,
      source: service(record),
      principal: who,
      identity: record.userIdentity.type,
      arn: record.userIdentity.arn,
      key_id: record.userIdentity.accessKeyId,
      region: record.awsRegion,
      ip: record.sourceIPAddress,
      agent: record.userAgent.slice(0, 200),
      error: record.errorCode,
      message: (record.errorMessage || "").slice(0, 300),
      read_only: record.readOnly,
      kind: record.eventType,
      account: record.recipientAccountId,
    });
    if (record.requestParameters) event.request = dumps(record.requestParameters).slice(0, 2000);
    if (record.additionalEventData) event.extra = dumps(record.additionalEventData).slice(0, 500);
    if (signin(record)) event.result = record.responseElements.ConsoleLogin;
    return event;
  }

  function finding(rule, time, key, fields) {
    const [severity, source] = RULES[rule];
    return { sk: `${time}#${rule}#${key}`, rule, severity, source, time, key, ack: false, ...compact(fields) };
  }

  function readTrail(account, made) {
    const trail = { days: new Map(), events: new Map(), combos: new Map(), findings: [] };
    const writers = new Set();
    const logins = new Set();
    for (const day of account.trailDays) {
      const records = account.records(day);
      if (!records.length) continue;
      const counts = { events: 0, writes: 0, errors: 0, signins: 0 };
      const lists = { sources: new Map(), principals: new Map(), regions: new Map(), error_codes: new Map(), changes: new Map(), denied: new Map() };
      const combos = new Map();
      const events = [];
      const fresh = [];
      const about = (rule, record, who) => finding(rule, record.eventTime, record.eventID, {
        principal: who, region: record.awsRegion, ip: record.sourceIPAddress, event_name: record.eventName, event_source: service(record),
        error: record.errorCode, day, event_sk: `${record.eventTime}#${record.eventID}`,
      });
      for (const record of records) {
        const who = principal(record);
        const source = service(record);
        const error = record.errorCode || "";
        const kind = signin(record) ? "s" : write(record) ? "w" : "r";
        counts.events += 1;
        counts.writes += kind === "w" ? 1 : 0;
        counts.signins += kind === "s" ? 1 : 0;
        counts.errors += error ? 1 : 0;
        add(lists.sources, source);
        add(lists.principals, who);
        add(lists.regions, record.awsRegion);
        if (error) add(lists.error_codes, error);
        if (kind === "w" && !error) add(lists.changes, `${source}:${record.eventName}`);
        const parts = { principal: who, source, name: kind === "r" ? "" : record.eventName, region: record.awsRegion, error, ip: record.sourceIPAddress, kind };
        const key = Object.values(parts).join("\x1f");
        const combo = combos.get(key) || { parts, amount: 0 };
        combo.amount += 1;
        combos.set(key, combo);
        const hits = check(record);
        hits.forEach((rule) => trail.findings.push(about(rule, record, who)));
        if (hits.length || kind !== "r" || error || record.userIdentity.type === "Root") events.push(shown(record, who));
        // A principal or an address of a sign-in seen for the first time.
        if (kind === "w" && !error && !byAws(record) && !writers.has(who)) {
          writers.add(who);
          fresh.push(about("new_principal", record, who));
        }
        const login = `${who}|${record.sourceIPAddress}`;
        if (kind === "s" && record.responseElements.ConsoleLogin === "Success" && !logins.has(login)) {
          logins.add(login);
          fresh.push(about("new_login_ip", record, who));
        }
        if (DENIED.includes(error)) {
          add(lists.denied, who);
          if (lists.denied.get(who) === DENIED_THRESHOLD) {
            trail.findings.push(finding("access_denied", day > account.first ? record.eventTime : made, `${day}#${who}`, { principal: who, day, details: { threshold: DENIED_THRESHOLD } }));
          }
        }
      }
      if (day >= account.learnedUntil) trail.findings.push(...fresh);
      trail.days.set(day, { sk: "DAY#" + day, day, updated: day < account.today ? day + "T23:59:59Z" : now(), ...counts, ...Object.fromEntries(Object.entries(lists).map(([name, value]) => [name, Object.fromEntries(value)])) });
      trail.combos.set(day, [...combos.values()]);
      trail.events.set(day, events.sort((a, b) => compare(b.sk, a.sk)));
    }
    for (const item of account.insights()) {
      trail.findings.push(finding("insight", item.start, item.id, {
        event_name: item.name, event_source: item.source, region: item.region, day: item.start.slice(0, 10), error: item.error,
        details: compact({ type: item.type, baseline: item.baseline, average: item.average, duration: item.duration, who: item.who }),
      }));
    }
    return trail;
  }

  // Costs ------------------------------------------------------------------------

  const COST_FIELDS = ["service", "region", "project", "kind", "usage"];
  const NOT_USAGE = ["Tax", "Credit", "Refund"];

  // The sums of some lines of the reports, as the page shows a month.
  function sums(lines) {
    const maps = Object.fromEntries(["kinds", "days", "usage_days", "services", "regions", "projects", "usage"].map((name) => [name, new Map()]));
    const dayServices = {};
    let total = 0;
    for (const line of lines) {
      total += line.amount;
      add(maps.kinds, line.kind, line.amount);
      add(maps.days, line.day, line.amount);
      add(maps.services, line.service, line.amount);
      add(maps.regions, line.region, line.amount);
      add(maps.projects, line.project || UNTAGGED, line.amount);
      if (NOT_USAGE.includes(line.kind)) continue;
      add(maps.usage_days, line.day, line.amount);
      add(dayServices[line.day] = dayServices[line.day] || new Map(), line.service, line.amount);
      add(maps.usage, `${line.service} · ${line.usage}`, line.amount);
    }
    maps.usage = new Map(Object.entries(biggest(maps.usage, USAGE_LIMIT)));
    return {
      total: round(total),
      ...Object.fromEntries(Object.entries(maps).map(([name, value]) => [name, rounded(value)])),
      day_services: Object.fromEntries(Object.entries(dayServices).map(([day, value]) => [day, rounded(value)])),
    };
  }

  function readCosts(account, until) {
    const lines = account.costs(until);
    const updated = iso(until);
    const today = account.dayOf(until);
    const months = {};
    for (const period of [...new Set(lines.map((line) => line.day.slice(0, 7)))]) {
      const own = lines.filter((line) => line.day.startsWith(period));
      months[period] = { sk: period, period, currency: "USD", updated, rows: own.length, ...sums(own), files: 1, export_time: updated };
    }
    const month = months[today.slice(0, 7)] || { total: 0, services: {} };
    const start = Date.parse(today.slice(0, 7) + "-01T00:00:00Z");
    const passed = (until - start) / (Date.parse(account.monthsBack(today, -1) + "T00:00:00Z") - start);
    const budgets = (seed.costs.budgets || []).map((budget) => {
      const actual = budget.service ? month.services[budget.service] || 0 : month.total;
      return {
        name: budget.name, type: "COST", time_unit: "MONTHLY", limit: budget.limit, unit: "USD",
        actual: Number(actual.toFixed(2)), forecast: Number((passed > 0 ? actual / passed : actual).toFixed(2)),
      };
    });
    return { lines, months, budgets: { sk: "SNAPSHOT", updated, budgets } };
  }

  // The checks of the daily job, as of the first visit.
  function checkCosts(account, until) {
    const { months, budgets } = readCosts(account, until);
    const made = iso(until);
    const period = made.slice(0, 7);
    const found = [];
    for (const { name, limit, actual, forecast, unit } of budgets.budgets) {
      const rule = actual > limit ? "budget_exceeded" : forecast > limit ? "budget_forecast" : "";
      if (rule) found.push(finding(rule, made, `${period}#${name}`, { details: { budget: name, limit, actual, forecast, unit } }));
    }
    const usage = (day) => ((months[day.slice(0, 7)] || {}).usage_days || {})[day];
    const day = account.addDays(made.slice(0, 10), -2);
    const before = Array.from({ length: SPIKE_DAYS }, (_, index) => usage(account.addDays(day, -1 - index))).filter((value) => value !== undefined).sort((a, b) => a - b);
    if (before.length >= SPIKE_MIN_BASELINE) {
      const half = before.length >> 1;
      const median = before.length % 2 ? before[half] : round((before[half - 1] + before[half]) / 2);
      const amount = usage(day);
      if (amount >= SPIKE_MIN_USD && amount > SPIKE_FACTOR * median) {
        const services = Object.fromEntries(Object.entries(months[day.slice(0, 7)].day_services[day]).sort((a, b) => b[1] - a[1]).slice(0, 3));
        found.push(finding("cost_spike", made, day, { day, details: { day, amount, median, services } }));
      }
    }
    const previous = (months[account.monthsBack(made.slice(0, 10), 1).slice(0, 7)] || {}).services;
    for (const [name, amount] of Object.entries(previous ? (months[period] || {}).services || {} : {})) {
      if (amount >= 0.01 && (previous[name] || 0) < 0.01) found.push(finding("new_service", made, `${period}#${name}`, { details: { service: name, amount } }));
    }
    return found;
  }

  // Recommendations ----------------------------------------------------------------

  function recommendations(account, made) {
    const spec = seed.recommendations;
    const refreshed = iso(Date.parse(made) - spec.refreshed_days_ago * 86400000);
    const items = spec.rows.map((row) => ({
      id: row.recommendation_id,
      action: row.action_type,
      type: row.current_resource_type || "",
      recommended_type: row.recommended_resource_type || "",
      current: row.current_resource_summary || "",
      recommended: row.recommended_resource_summary || "",
      resource: (row.resource_arn || "").split("/").pop().split(":").pop(),
      arn: row.resource_arn || "",
      region: row.region || "",
      cost: Number(row.estimated_monthly_cost_before_discount || 0),
      savings: Number(row.estimated_monthly_savings_after_discount || row.estimated_monthly_savings_before_discount || 0),
      percent: Number(row.estimated_savings_percentage_after_discount || 0),
      currency: row.currency_code || "USD",
      effort: row.implementation_effort || "",
      restart: row.restart_needed === "true",
      rollback: row.rollback_possible === "true",
      source: row.recommendation_source || "",
      refreshed: refreshed.slice(0, 19),
      project: row.tags ? JSON.parse(row.tags).Project || "" : "",
    })).sort((a, b) => b.savings - a.savings);
    const found = items.filter((item) => item.savings >= SAVINGS_MIN_USD).map(({ id, region, action, type, resource, savings, currency, current, recommended }) =>
      finding("savings", made, id, { region, details: { action, type, resource, savings, currency, current, recommended } }));
    return {
      found,
      snapshot: {
        sk: "SNAPSHOT", updated: made, export_time: refreshed, count: items.length,
        savings: Number(items.reduce((sum, item) => sum + item.savings, 0).toFixed(2)), currency: "USD", items,
      },
    };
  }

  // The account ----------------------------------------------------------------------

  let built = null;

  function account(data) {
    if (built && built.made === data.made && Date.now() - built.at < REBUILD_MS) return built;
    const at = Date.now();
    const source = window.DemoAccount(seed, Date.parse(data.made), Math.max(at, Date.parse(data.made)));
    const trail = readTrail(source, data.made);
    const advice = recommendations(source, data.made);
    const findings = [...trail.findings, ...checkCosts(source, Date.parse(data.made)), ...advice.found].sort((a, b) => compare(b.sk, a.sk));
    built = { at, made: data.made, source, trail, findings, costs: readCosts(source, Math.max(at, Date.parse(data.made))), advice: advice.snapshot, traffic: new Map() };
    return built;
  }

  // The findings with what the visitor acknowledged; those of the rules the
  // seed names are acknowledged from the start.
  function findings(data) {
    const read = seed.trail.acknowledged || [];
    return account(data).findings.map((item) => ({
      ...item,
      ...(data.acks[item.sk] || (read.includes(item.rule) ? { ack: true, ack_by: site.email, ack_at: item.time } : {})),
    }));
  }

  const today = (data) => account(data).source.today;
  const addDays = (data, day, count) => account(data).source.addDays(day, count);

  function range(first, last, most = TRAIL_DAYS_MAX) {
    if (!DAY.test(first) || !DAY.test(last) || first > last || (Date.parse(last) - Date.parse(first)) / 86400000 >= most) fail(400, "bad_range");
  }

  function eachDay(data, first, last) {
    const days = [];
    for (let day = last; day >= first; day = addDays(data, day, -1)) days.push(day);
    return days;
  }

  const min = (a, b) => (a < b ? a : b);
  const max = (a, b) => (a > b ? a : b);

  // Overview and CloudTrail ------------------------------------------------------------

  function overview(data) {
    const { costs, source } = account(data);
    const day = source.today;
    const period = day.slice(0, 7);
    const previous = source.monthsBack(day, 1).slice(0, 7);
    const before = costs.months[previous];
    const since = iso(Date.now() - 7 * 86400000);
    const recent = findings(data).filter((item) => item.sk >= since);
    return {
      today: day,
      period,
      month: costs.months[period] || null,
      previous: before ? { period: previous, total: before.total, days: before.usage_days } : null,
      budgets: costs.budgets,
      findings: {
        critical: recent.filter((item) => item.severity === "critical").length,
        warning: recent.filter((item) => item.severity === "warning").length,
        open: recent.filter((item) => !item.ack).length,
        latest: recent.slice(0, 8),
      },
      trail: trailDays(data, source.addDays(day, -13), day),
    };
  }

  function trailDays(data, from, to) {
    const last = to || today(data);
    if (!DAY.test(last)) fail(400, "bad_range");
    const first = from || addDays(data, last, -13);
    range(first, last);
    return [...account(data).trail.days.values()].filter((item) => item.day >= first && item.day <= last);
  }

  const EVENT_FIELDS = ["principal", "source", "name", "region", "ip", "error"];

  function eventFilter(query) {
    const fields = EVENT_FIELDS.filter((name) => query(name)).map((name) => [name, name === "error" && query(name) === NO_ERROR ? "" : query(name)]);
    return { fields, errors: query("errors") === "1", writes: query("writes") === "1", text: query("q").slice(0, 200).toLowerCase() };
  }

  // The findings of the events of some days, by the event.
  function eventFindings(data, first, last) {
    const found = {};
    for (const item of findings(data).reverse()) {
      if (item.event_sk && item.sk.slice(0, 10) >= first && item.sk.slice(0, 10) <= last) (found[item.event_sk] = found[item.event_sk] || []).push(item);
    }
    return found;
  }

  function trailEvents(data, query) {
    const day = query("day");
    const last = query("to") || day || today(data);
    const first = query("from") || day || last;
    if (day && !DAY.test(day)) fail(400, "bad_day");
    range(first, last);
    const { fields, errors, writes, text } = eventFilter(query);
    const alerts = eventFindings(data, first, last);
    const { events } = account(data).trail;
    const cursor = query("cursor");
    const found = eachDay(data, first, last).flatMap((current) => events.get(current) || []).filter((item) => {
      if (cursor && item.sk >= cursor) return false;
      if (query("alerts") === "1" && !alerts[item.sk]) return false;
      if (errors && !item.error) return false;
      if (writes && (item.read_only || item.name === "ConsoleLogin")) return false;
      if (text && ![...EVENT_FIELDS, "arn"].some((name) => (item[name] || "").toLowerCase().includes(text))) return false;
      return fields.every(([name, value]) => (item[name] || "") === value);
    });
    const page = found.slice(0, EVENTS_PAGE).map((item) => (alerts[item.sk] ? { ...item, findings: alerts[item.sk] } : item));
    return { from: first, to: last, items: page, next_cursor: found.length > EVENTS_PAGE ? page[page.length - 1].sk : null };
  }

  // The calls a filter keeps: per day for the chart, and for start…end the
  // tiles and the lists.
  function trailSummary(data, query) {
    const last = query("to") || today(data);
    const first = query("from") || addDays(data, last, -13);
    const start = query("start") || query("day") || last;
    const end = query("end") || query("day") || last;
    range(first, last);
    range(start, end);
    range(min(first, start), max(last, end));
    const { fields, errors, writes, text } = eventFilter(query);
    const { combos } = account(data).trail;
    const days = {};
    const period = { events: 0, writes: 0, errors: 0, signins: 0 };
    const lists = { principals: new Map(), sources: new Map(), changes: new Map(), error_codes: new Map(), regions: new Map() };
    let any = false;
    for (const day of eachDay(data, min(first, start), max(last, end))) {
      const inside = day >= start && day <= end;
      const total = combos.get(day);
      const found = total ? { events: 0, writes: 0, errors: 0, signins: 0 } : null;
      any = any || (inside && Boolean(total));
      for (const { parts, amount } of total || []) {
        if ((errors && !parts.error) || (writes && parts.kind !== "w") || !fields.every(([name, value]) => parts[name] === value)) continue;
        if (text && !EVENT_FIELDS.some((name) => parts[name].toLowerCase().includes(text))) continue;
        for (const target of inside ? [found, period] : [found]) {
          target.events += amount;
          if (parts.kind === "w") target.writes += amount;
          if (parts.kind === "s") target.signins += amount;
          if (parts.error) target.errors += amount;
        }
        if (!inside) continue;
        add(lists.principals, parts.principal, amount);
        add(lists.sources, parts.source, amount);
        add(lists.regions, parts.region, amount);
        if (parts.error) add(lists.error_codes, parts.error, amount);
        else if (parts.kind === "w") add(lists.changes, `${parts.source}:${parts.name}`, amount);
      }
      if (day >= first && day <= last) days[day] = found;
    }
    return { days, day: any ? { ...period, ...Object.fromEntries(Object.entries(lists).map(([name, counts]) => [name, biggest(counts)])) } : null };
  }

  // Costs of a period -------------------------------------------------------------------

  function costSummary(data, query, first, last) {
    range(first, last, COST_DAYS_MAX);
    const { costs } = account(data);
    const fields = COST_FIELDS.filter((name) => query(name)).map((name) => [name, query(name)]);
    const text = query("q").slice(0, 200).toLowerCase();
    const value = (line, name) => (name === "project" ? line.project || UNTAGGED : line[name]);
    const lines = costs.lines.filter((line) => line.day >= first && line.day <= last && fields.every(([name, wanted]) => value(line, name) === wanted)
      && (!text || COST_FIELDS.some((name) => value(line, name).toLowerCase().includes(text))));
    const months = Object.values(costs.months).filter((month) => month.period >= first.slice(0, 7) && month.period <= last.slice(0, 7));
    return {
      from: first, to: last, empty: !months.length, missing: [], currency: "USD", updated: months.length ? months[0].updated : "",
      ...sums(lines), filtered: Boolean(fields.length || text),
    };
  }

  // Traffic -------------------------------------------------------------------------------

  const TOTALS = ["requests", "bytes", "s2xx", "s3xx", "s4xx", "s5xx", "hits", "time_ms"];
  const LISTS = {
    path: "paths", status: "statuses", method: "methods", ip: "ips", country: "countries", agent: "agents",
    referrer: "referrers", result: "results", requester: "requesters", error: "errors", hour: "hours",
  };
  const part = (request, name) => String(request[name] === undefined ? "" : request[name]);

  // The requests of a source on a day; null for a day without logs.
  function requests(data, source, day) {
    const { traffic, source: made } = account(data);
    const key = `${source}#${day}`;
    if (!traffic.has(key)) {
      const spec = seed.traffic.sources.find((item) => item.source === source);
      const found = spec && made.trafficDays.includes(day) ? made.requests(spec, day) : [];
      traffic.set(key, found.length ? found : null);
    }
    return traffic.get(key);
  }

  const noTotals = () => Object.fromEntries(TOTALS.map((name) => [name, 0]));

  function count(totals, request) {
    totals.requests += 1;
    totals.bytes += request.bytes;
    totals.time_ms += request.time_ms;
    const group = Math.floor(request.status / 100);
    if (group >= 2 && group <= 5) totals[`s${group}xx`] += 1;
    if (["Hit", "RefreshHit"].includes(request.result)) totals.hits += 1;
  }

  function trafficSource(query) {
    const source = query("source");
    if (!/^(cloudfront|s3)\/[\w.-]{1,100}$/.test(source)) fail(400, "bad_source");
    return source;
  }

  // Per day of first…last the totals of what a filter keeps, and for
  // start…end the totals together with their lists.
  function trafficCounts(data, source, first, last, start, end, keep) {
    const days = {};
    const totals = noTotals();
    const lists = Object.fromEntries(Object.values(LISTS).map((name) => [name, new Map()]));
    let any = false;
    for (const day of eachDay(data, min(first, start), max(last, end))) {
      const inside = day >= start && day <= end;
      const found = requests(data, source, day);
      const own = found ? noTotals() : null;
      any = any || (inside && Boolean(found));
      for (const request of found || []) {
        if (!keep(request)) continue;
        count(own, request);
        if (!inside) continue;
        count(totals, request);
        for (const [name, target] of Object.entries(LISTS)) {
          const value = part(request, name);
          if (value) add(lists[target], value);
        }
      }
      if (day >= first && day <= last) days[day] = own;
    }
    return { days, counts: any ? { ...totals, ...Object.fromEntries(Object.entries(lists).map(([name, counts]) => [name, biggest(counts)])) } : null };
  }

  function traffic(data, name, query) {
    const source = trafficSource(query);
    const last = query("to") || today(data);
    const first = query("from") || addDays(data, last, -13);
    const all = () => true;
    if (name === "days") {
      range(first, last);
      return { source, days: trafficCounts(data, source, first, last, first, last, all).days };
    }
    if (name === "day" && (query("from") || query("to"))) {
      range(query("from"), query("to"));
      return { source, from: first, to: last, counts: trafficCounts(data, source, first, last, first, last, all).counts };
    }
    if (name === "day") {
      const day = query("day") || today(data);
      if (!DAY.test(day)) fail(400, "bad_day");
      return { source, day, counts: trafficCounts(data, source, day, day, day, day, all).counts };
    }
    const start = query("start") || first;
    const end = query("end") || last;
    range(first, last);
    range(start, end);
    range(min(first, start), max(last, end));
    const fields = Object.keys(LISTS).filter((field) => query(field)).map((field) => [field, query(field)]);
    const text = query("q").slice(0, 200).toLowerCase();
    const errors = query("errors") === "1";
    return { source, ...trafficCounts(data, source, first, last, start, end, (request) => (!errors || request.status >= 400)
      && fields.every(([field, value]) => part(request, field) === value)
      && (!text || Object.keys(LISTS).some((field) => part(request, field).toLowerCase().includes(text)))) };
  }

  // Findings and settings --------------------------------------------------------------------

  function findingFilter(severity, rule) {
    if (rule && !RULES[rule]) fail(400, "bad_rule");
    return (item) => (!["critical", "warning"].includes(severity) || item.severity === severity) && (!rule || item.rule === rule);
  }

  function listFindings(data, query) {
    const keep = findingFilter(query("severity"), query("rule"));
    const cursor = query("cursor");
    const found = findings(data).filter((item) => keep(item) && (!cursor || item.sk < cursor));
    const items = found.slice(0, FINDINGS_PAGE);
    return { items, next_cursor: found.length > FINDINGS_PAGE ? items[items.length - 1].sk : null };
  }

  function acknowledge(data, body) {
    if (typeof body.ack !== "boolean") fail(400, "bad_flag");
    const item = findings(data).find(({ sk }) => sk === body.sk) || fail(404, "finding_not_found");
    data.acks[item.sk] = { ack: body.ack, ack_by: body.ack ? site.email : "", ack_at: body.ack ? now() : "" };
    return { ...item, ...data.acks[item.sk] };
  }

  function acknowledgeAll(data, body) {
    const rule = String(body.rule || "");
    const severity = String(body.severity || "");
    const keep = findingFilter(severity, rule);
    const open = findings(data).filter((item) => !item.ack && keep(item));
    open.forEach((item) => { data.acks[item.sk] = { ack: true, ack_by: site.email, ack_at: now() }; });
    return { acked: open.length, rule, severity };
  }

  function savePrefs(data, body) {
    for (const flag of ["digest", "alerts"]) {
      if (body[flag] === undefined) continue;
      if (typeof body[flag] !== "boolean") fail(400, "bad_flag");
      data.prefs[flag] = body[flag];
    }
    return data.prefs;
  }

  function saveSettings(data, body) {
    const { muted, regions, ignored } = body;
    if (muted !== undefined && (!Array.isArray(muted) || muted.some((rule) => !RULES[rule]))) fail(400, "bad_rule");
    if (regions !== undefined && (!Array.isArray(regions) || regions.length > 40 || regions.some((region) => !REGION.test(region)))) fail(400, "bad_region");
    if (ignored !== undefined && (!Array.isArray(ignored) || ignored.length > 50 || ignored.some((item) => !PATTERN.test(item)))) fail(400, "bad_pattern");
    const unique = (values) => [...new Set(values)];
    data.settings = {
      muted: muted ? unique(muted).sort() : data.settings.muted,
      ignored: ignored ? unique(ignored) : data.settings.ignored,
      regions: regions ? unique(regions).sort() : data.settings.regions,
      updated_at: now(),
      updated_by: site.email,
    };
    return data.settings;
  }

  const ruleList = () => Object.entries(RULES).map(([id, [severity, source]]) => ({ id, severity, source }));

  const ruleParams = (data) => ({
    denied_threshold: DENIED_THRESHOLD,
    learn_days: LEARN_DAYS,
    spike_factor: SPIKE_FACTOR,
    spike_min_usd: SPIKE_MIN_USD,
    spike_days: SPIKE_DAYS,
    spike_baseline: SPIKE_MIN_BASELINE,
    savings_min_usd: SAVINGS_MIN_USD,
    regions: data.settings.regions,
  });

  // Administration -------------------------------------------------------------------------------

  function users(data) {
    const own = { email: site.email, status: "CONFIRMED", admin: true, mfa: false, prefs: data.prefs, self: true };
    return [own, ...USERS].map((user) => ({
      username: user.email, sso: false, enabled: true, self: false, created: iso(Date.parse(data.made) - 60 * 86400000), ...user,
    })).sort((a, b) => compare(a.email, b.email));
  }

  // Two loads of past days, to look at: the demo has no buckets to read.
  function loads(data) {
    const { source, trail } = account(data);
    const load = (age, from, to, fields) => {
      const started = Date.parse(data.made) - age * 86400000;
      return {
        sk: `${iso(started)}#demo${age}`, from: source.addDays(source.first, -from), to: source.addDays(source.first, -to), keep_days: 365,
        keep_until: Math.floor(started / 1000) + 365 * 86400, trail: true, costs: false, by: site.email, started: iso(started),
        updated: iso(started + 240000), next_day: "", next_month: "", months: 0, ...fields,
      };
    };
    const events = [...trail.events.values()].reduce((sum, items) => sum + items.length, 0);
    return [
      load(3, 33, 4, { status: "done", costs: true, days: 30, files: 2110, records: 41200, events, months: 2 }),
      load(5, 124, 35, { status: "stopped", days: 12, files: 830, records: 15900, events: Math.round(events * 0.4) }),
    ];
  }

  function startLoad(data, body) {
    const yesterday = addDays(data, today(data), -1);
    const { from, to, keep_days: keep } = body;
    if (!DAY.test(from) || !DAY.test(to) || from > to || to > yesterday || (Date.parse(to) - Date.parse(from)) / 86400000 >= BACKFILL_DAYS_MAX) fail(400, "bad_backfill_range");
    if (!Number.isInteger(keep) || keep < 1 || keep > KEEP_DAYS_MAX) fail(400, "bad_keep");
    if (!body.trail && !body.costs) fail(400, "bad_backfill_kinds");
    return refuse();
  }

  function admin(method, [name], body, data) {
    if (name === "settings" && method === "PUT") return saveSettings(data, body);
    if (name === "refresh" && method === "POST") return refuse();
    if (name === "backfill" && method === "GET") return { items: loads(data), event_days: EVENT_DAYS };
    if (name === "backfill" && method === "POST") return startLoad(data, body);
    if (name === "users" && method === "GET") return { items: users(data) };
    if (name === "users" && method === "POST" && !EMAIL.test(String(body.email || "").trim())) fail(400, "bad_email");
    if (name === "users" || name === "backfill") return refuse();
    return fail(404, "not_found");
  }

  serve({
    seed: (date) => ({ made: iso(date), settings: { muted: [], ignored: [], regions: REGIONS, updated_at: "", updated_by: "" }, prefs: { digest: true, alerts: true }, acks: {} }),

    handle({ method, parts, query: params, body }, data) {
      const query = (name) => (params.get(name) || "").trim();
      const route = `${method} ${parts.join("/")}`;
      switch (route) {
        case "GET me":
          // demo: false, so that the page shows what a demo with a server hides.
          return {
            email: site.email, admin: true, demo: false, prefs: data.prefs, mail: false, account: seed.account,
            rules: ruleList(), rule_params: ruleParams(data), sources: { costs: true, trail: true },
          };
        case "PUT me/prefs": return savePrefs(data, body);
        case "GET overview": return overview(data);
        case "GET costs": return { periods: Object.keys(account(data).costs.months).sort() };
        case "GET costs/summary": return costSummary(data, query, query("from"), query("to"));
        case "GET budgets": return account(data).costs.budgets;
        case "GET trail/days": return { items: trailDays(data, query("from"), query("to")) };
        case "GET trail/summary": return trailSummary(data, query);
        case "GET trail/events": return trailEvents(data, query);
        case "GET findings": return listFindings(data, query);
        case "PATCH findings": return acknowledge(data, body);
        case "POST findings/ack": return acknowledgeAll(data, body);
        case "GET recommendations": return account(data).advice;
        case "GET traffic": return { sources: seed.traffic.sources.map(({ source }) => ({
          source, kind: source.split("/")[0], last: eachDay(data, addDays(data, today(data), -2), today(data)).find((day) => requests(data, source, day)) || "",
        })).sort((a, b) => compare(a.source, b.source)) };
        case "GET traffic/days":
        case "GET traffic/day":
        case "GET traffic/summary": return traffic(data, parts[1], query);
        case "GET rules": return { rules: ruleList(), settings: data.settings, params: ruleParams(data) };
        case "GET version":
          return {
            version: site.version, repository: site.repository, url: `https://github.com/${site.repository}/releases`,
            latest: site.version, newer: [], checked_at: now(), error: null,
          };
        default:
      }
      if (parts[0] === "costs" && method === "GET" && parts.length <= 3) {
        if (!PERIOD.test(parts[1])) fail(400, "bad_period");
        if (parts.length === 2) return account(data).costs.months[parts[1]] || { period: parts[1], empty: true };
        const first = parts[1] + "-01";
        if (parts[2] === "summary") return costSummary(data, query, first, addDays(data, account(data).source.monthsBack(first, -1), -1));
      }
      if (method === "GET" && parts[0] === "trail" && parts[1] === "events" && parts.length === 4) {
        if (!DAY.test(parts[2])) fail(400, "bad_day");
        const item = (account(data).trail.events.get(parts[2]) || []).find(({ sk }) => sk === parts[3]) || fail(404, "event_not_found");
        const found = eventFindings(data, parts[2], parts[2])[item.sk];
        return found ? { ...item, findings: found } : item;
      }
      if (parts[0] === "admin") return admin(method, parts.slice(1), body, data);
      return fail(404, "not_found");
    },
  });
})();
