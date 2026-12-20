// The made-up AWS account of the static demo: what the cost report, the logs
// of CloudTrail and the access logs of an account would hold, made from
// seed/seed.json. The same day is the same each time it is made, so nothing
// of it has to be kept in the browser.
//
// The examples count their days back from `made`, the first visit; the
// routine goes on from there, up to `now`.
window.DemoAccount = function (seed, made, now) {
  "use strict";

  const DAY = 86400000;
  const iso = (moment) => new Date(moment).toISOString().replace(/\.\d+Z$/, "Z");
  const dayOf = (moment) => iso(moment).slice(0, 10);
  const midnight = (day) => Date.parse(day + "T00:00:00Z");
  const addDays = (day, count) => dayOf(midnight(day) + count * DAY);
  const weekend = (day) => [0, 6].includes(new Date(midnight(day)).getUTCDay());
  const first = dayOf(made);
  const today = dayOf(now);
  // Days from the first visit back to a day; negative after it.
  const back = (day) => Math.round((midnight(first) - midnight(day)) / DAY);

  // The first day of the month `count` months before that of `day`.
  function monthsBack(day, count) {
    return dayOf(Date.UTC(Number(day.slice(0, 4)), Number(day.slice(5, 7)) - 1 - count, 1));
  }

  // Random numbers that a text decides: the same ones for the same text.
  function random(text) {
    let state = 2166136261;
    for (let index = 0; index < text.length; index += 1) state = Math.imul(state ^ text.charCodeAt(index), 16777619);
    const next = () => {
      state = (state + 0x6d2b79f5) | 0;
      let value = Math.imul(state ^ (state >>> 15), 1 | state);
      value = (value + Math.imul(value ^ (value >>> 7), 61 | value)) ^ value;
      return ((value ^ (value >>> 14)) >>> 0) / 4294967296;
    };
    const whole = (low, high) => low + Math.floor(next() * (high - low + 1));
    return {
      next,
      whole,
      between: (low, high) => low + next() * (high - low),
      pick: (list) => list[whole(0, list.length - 1)],
      // One of the keys of a map, by their weights.
      weighted(choices) {
        const entries = Object.entries(choices || {});
        let left = next() * entries.reduce((sum, [, weight]) => sum + weight, 0);
        for (const [key, weight] of entries) {
          left -= weight;
          if (left < 0) return key;
        }
        return entries.length ? entries[entries.length - 1][0] : "";
      },
      // Between low and high, mostly around mode.
      triangular(low, high, mode) {
        const part = next();
        const middle = (mode - low) / (high - low);
        return part < middle
          ? low + Math.sqrt(part * (high - low) * (mode - low))
          : high - Math.sqrt((1 - part) * (high - low) * (high - mode));
      },
      hex: (length) => Array.from({ length }, () => "0123456789abcdef"[whole(0, 15)]).join(""),
      key: () => Array.from({ length: 16 }, () => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[whole(0, 31)]).join(""),
    };
  }

  // Costs --------------------------------------------------------------------

  // The lines of the reports up to a moment: one per day and service, the
  // spike, and tax and credits on the months that are closed.
  function costs(until) {
    const spec = seed.costs;
    const last = dayOf(until);
    const spikeDay = spec.spike ? addDays(first, -spec.spike.days_ago) : "";
    const start = monthsBack(first, spec.months - 1);
    const lines = [];
    const usage = {};
    const line = (day, entry, amount, kind = "Usage") => {
      lines.push({
        day, service: entry.code, region: entry.region || "global", project: entry.project || "",
        kind, usage: entry.usage || "?", amount: Number(amount.toFixed(6)),
      });
      if (kind !== "Usage") return;
      const month = usage[day.slice(0, 7)] = usage[day.slice(0, 7)] || new Map();
      const sum = month.get(entry.code) || { entry, amount: 0 };
      sum.amount += amount;
      month.set(entry.code, sum);
    };
    for (let day = start; day <= last; day = addDays(day, 1)) {
      const dice = random("cost:" + day);
      // The report of the last day is a few hours in.
      const share = day === last ? (until - midnight(day)) / DAY : 1;
      for (const entry of spec.services) {
        if (entry.this_month && day.slice(0, 7) < first.slice(0, 7)) continue;
        let amount;
        if (entry.monthly !== undefined) {
          amount = day.endsWith("-01") ? entry.monthly : 0;
        } else {
          amount = entry.daily * (1 + dice.between(-spec.jitter, spec.jitter)) * share;
          if (entry.weekdays && weekend(day)) amount *= 0.1;
        }
        if (amount > 0) line(day, entry, amount);
      }
      if (day === spikeDay) line(day, spec.spike, spec.spike.amount);
    }
    for (const [period, services] of Object.entries(usage)) {
      if (period === last.slice(0, 7)) continue;
      for (const { entry, amount } of services.values()) line(period + "-01", { code: entry.code, region: entry.region, project: entry.project, usage: entry.usage }, amount * spec.tax_rate, "Tax");
    }
    for (const credit of spec.credits || []) {
      const month = monthsBack(first, credit.months_ago);
      if (month >= start) line(month, { code: "AmazonEC2", region: "global" }, credit.amount, "Credit");
    }
    return lines;
  }

  // CloudTrail ---------------------------------------------------------------

  function identity(spec, dice) {
    const account = seed.account;
    if (spec.type === "Root") {
      return { type: "Root", principalId: account, arn: `arn:aws:iam::${account}:root`, accountId: account, accessKeyId: "ASIA" + dice.key() };
    }
    if (spec.type === "IAMUser") {
      return {
        type: "IAMUser", principalId: "AIDA" + dice.key(), arn: `arn:aws:iam::${account}:user/${spec.user}`,
        accountId: account, accessKeyId: "AKIA" + dice.key(), userName: spec.user,
      };
    }
    if (spec.type === "AWSService") return { type: "AWSService", invokedBy: spec.service };
    return {
      type: "AssumedRole", principalId: `AROA${dice.key()}:${spec.session}`,
      arn: `arn:aws:sts::${account}:assumed-role/${spec.role}/${spec.session}`, accountId: account, accessKeyId: "ASIA" + dice.key(),
      sessionContext: {
        sessionIssuer: { type: "Role", principalId: "AROA" + dice.key(), arn: `arn:aws:iam::${account}:role/${spec.role}`, accountId: account, userName: spec.role },
        attributes: { mfaAuthenticated: "false" },
      },
    };
  }

  function record(principal, call, name, moment, dice) {
    const who = principal.identity;
    const service = who.type === "AWSService" ? who.service : "";
    const item = {
      eventVersion: "1.11",
      userIdentity: identity(who, dice),
      eventTime: iso(moment),
      eventSource: call.source + ".amazonaws.com",
      eventName: name,
      awsRegion: call.region || "eu-central-1",
      sourceIPAddress: service || principal.ip || "",
      userAgent: service || principal.agent || "",
      requestParameters: call.params,
      eventID: dice.hex(32),
      readOnly: !call.write,
      eventType: call.event_type || "AwsApiCall",
      managementEvent: true,
      recipientAccountId: seed.account,
    };
    if (name === "ConsoleLogin") {
      Object.assign(item, {
        eventType: "AwsConsoleSignIn", readOnly: false, responseElements: { ConsoleLogin: call.result || "Success" },
        additionalEventData: { MFAUsed: call.mfa || "Yes", LoginTo: "https://console.aws.amazon.com/console/home" },
      });
      if (call.result === "Failure") item.errorMessage = call.error_message || "Failed authentication";
    }
    if (call.error) Object.assign(item, { errorCode: call.error, errorMessage: call.error_message || "" });
    return item;
  }

  // The records of a day up to now: the routine of each principal and the
  // incidents.
  function records(day) {
    const spec = seed.trail;
    const dice = random("trail:" + day);
    const start = midnight(day);
    const found = [];
    for (const routine of spec.routine) {
      if (routine.weekdays && weekend(day)) continue;
      const principal = spec.principals[routine.principal];
      const [low, high] = routine.hours;
      const runs = dice.whole(...routine.runs);
      for (let run = 0; run < runs; run += 1) {
        const hour = runs === high - low + 1 ? low + run : dice.whole(low, high);
        const begun = start + (hour * 3600 + dice.whole(0, 3599)) * 1000;
        if (routine.signin) found.push(record(principal, { source: "signin", region: "us-east-1" }, "ConsoleLogin", begun, dice));
        for (const call of routine.calls) {
          if (dice.next() > (call.chance === undefined ? 1 : call.chance)) continue;
          for (let count = 0; count < call.per_run; count += 1) {
            found.push(record(principal, call, dice.pick(call.names), begun + dice.whole(5, 600) * 1000, dice));
          }
        }
      }
    }
    for (const incident of spec.incidents || []) {
      if (incident.days_ago !== back(day)) continue;
      const begun = Date.parse(`${day}T${incident.time}:00Z`);
      for (const call of incident.calls) {
        for (let count = 0; count < (call.count || 1); count += 1) {
          found.push(record(spec.principals[incident.principal], call, call.name, begun + (call.after || 0) * 60000 + count * 20000, dice));
        }
      }
    }
    // A run that begins just before midnight ends with the day.
    return found.filter((item) => item.eventTime.startsWith(day) && item.eventTime <= iso(now)).sort((a, b) => (a.eventTime < b.eventTime ? -1 : a.eventTime > b.eventTime ? 1 : 0));
  }

  // The unusual rates of CloudTrail Insights, their starts.
  function insights() {
    return (seed.insights || []).map((spec) => ({
      ...spec, id: random(`insight:${first}:${spec.source}:${spec.name}`).hex(32), start: `${addDays(first, -spec.days_ago)}T${spec.time}:00Z`,
    })).filter((item) => item.start <= iso(made));
  }

  // Traffic ------------------------------------------------------------------

  // The requests of a source on a day up to now: more by day than by night,
  // fewer at weekends.
  function requests(spec, day) {
    const dice = random(`traffic:${spec.source}:${day}`);
    const total = Math.floor(dice.whole(...spec.daily) * (weekend(day) && spec.weekend !== undefined ? spec.weekend : 1));
    // A few busy addresses and a long tail, from the ranges for documentation.
    const addresses = {};
    for (let rank = 1; rank <= (spec.addresses || 20); rank += 1) {
      const address = `${dice.pick(["192.0.2", "198.51.100", "203.0.113"])}.${dice.whole(1, 254)}`;
      addresses[address] = (addresses[address] || 0) + 1 / rank;
    }
    const worked = Object.fromEntries(Object.entries(spec.results || {}).filter(([name]) => name !== "Error"));
    const found = [];
    for (let count = 0; count < total; count += 1) {
      const moment = midnight(day) + Math.floor(dice.triangular(0, 86399, 14 * 3600)) * 1000;
      const status = Number(dice.weighted(spec.statuses));
      const request = {
        day, hour: iso(moment).slice(11, 13), ip: dice.weighted(addresses), method: dice.weighted(spec.methods), path: dice.weighted(spec.paths), status,
        bytes: status >= 300 ? 0 : Math.floor(dice.between(...spec.bytes)), time_ms: Math.floor(dice.between(...spec.ms)),
        referrer: dice.weighted(spec.referrers), agent: dice.weighted(spec.agents),
      };
      if (spec.source.startsWith("s3/")) {
        Object.assign(request, { requester: dice.weighted(spec.requesters), error: (spec.errors || {})[status] || "" });
      } else {
        Object.assign(request, { country: dice.weighted(spec.countries), result: status >= 400 ? "Error" : dice.weighted(worked) });
      }
      if (moment <= now) found.push(request);
    }
    return found;
  }

  const days = (count) => {
    const list = [];
    for (let day = addDays(first, 1 - count); day <= today; day = addDays(day, 1)) list.push(day);
    return list;
  };

  return {
    first, today, iso, dayOf, addDays, monthsBack, costs, records, insights, requests,
    trailDays: days(seed.trail.days),
    trafficDays: days(seed.traffic.days),
    // The records before this day only teach who the principals are.
    learnedUntil: addDays(first, -seed.trail.learned_days_ago),
  };
};
