// Audit gRPC service text (proto files + server wiring) for the exposures
// that turn an internal API into a public one.
//
// gRPC fails in boring, repeatable ways: plaintext h2c listeners, server
// reflection left on in prod, no auth interceptor while methods mutate
// state, unlimited message sizes, health checks exposed without auth, and
// .proto comments promising validation the server never performs.
//
// It reads text with line-scoped regexes — no protoc, no server, no live
// calls. A TLS/interceptor/limit mention or exempt marker suppresses the
// finding. The README says so plainly: a clean report means "no obvious
// exposure", not "the service is safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(\/\/|#)/.test(line) || /grpccheck:ignore|intentional|exempt/i.test(line);

export const RULES = [
  {
    id: "R001",
    severity: "high",
    title: "Plaintext h2c listener",
    test(ctx) {
      const lines = linesWith(ctx.text, /h2c|insecure|without\.tls|plaintext|credentials\.createInsecure/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !/test|example|localhost|127\.0\.0\.1/i.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Serve gRPC over TLS (or behind a terminating proxy that does); h2c on a network socket is cleartext RPC.",
  },
  {
    id: "R002",
    severity: "high",
    title: "Server reflection enabled",
    test(ctx) {
      const lines = linesWith(ctx.text, /reflection|Reflection\.Register|enable_reflection|reflection\.register/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !/disable|off|false/i.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Disable server reflection in production; it hands anyone the full service schema with zero auth.",
  },
  {
    id: "R003",
    severity: "high",
    title: "Mutating methods with no auth interceptor",
    test(ctx) {
      const hasMut = /(Create|Update|Delete|Mutate|Write|Set)\w*\s*\(/i.test(ctx.text);
      if (!hasMut) return null;
      if (/interceptor|middleware|auth|credentials|metadata.*(token|key)/i.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /(Create|Update|Delete|Mutate|Write|Set)\w*\s*\(/i);
      return `line(s) ${lines.slice(0, 6).join(", ")} (mutating RPCs, no interceptor/auth vocabulary)`;
    },
    fix: "Gate mutating RPCs with an auth interceptor; without one, anyone who can reach the port can call them.",
  },
  {
    id: "R004",
       severity: "medium",
    title: "No message size limits",
    test(ctx) {
      const serves = /Server\(|createServer|addService|grpc\.server/i.test(ctx.text);
      if (!serves) return null;
      if (/max.*(message|size|bytes|length)|MaxRecvMsgSize|MaxSendMsgSize|grpc\.max/i.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /Server\(|createServer|addService/i);
      return lines.length ? `line(s) ${lines.slice(0, 6).join(", ")} (server with no message-size bound)` : null;
    },
    fix: "Set MaxRecvMsgSize/MaxSendMsgSize; the 4MB default (or none) lets one message exhaust the server.",
  },
  {
    id: "R005",
    severity: "medium",
    title: "Health check without auth",
    test(ctx) {
      const lines = linesWith(ctx.text, /HealthServicer|grpc\.health|Health\.?Check|healthCheck|health[_ -]?check/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !/auth|secure|internal/i.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Keep health endpoints internal or authenticated; a public health service leaks deployment topology to scanners.",
  },
  {
    id: "R006",
    severity: "medium",
    title: "Verbose error details to client",
    test(ctx) {
      const lines = linesWith(ctx.text, /status\.Details|err\.Error\(\)\.Error\(\)|withDetails|set_details|setDetails|debug_error_string/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Return codes plus short messages; rich error details hand internals to anyone who triggers an error.",
  },
  {
    id: "R007",
    severity: "low",
    title: "Streaming RPC with no flow control mention",
    test(ctx) {
      const lines = linesWith(ctx.text, /stream\s+\w+/i);
      if (!lines.length) return null;
      if (/flow|window|backpressure|buffer|throttle/i.test(ctx.text)) return null;
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Document or enforce flow control on streams; an unbounded stream is a slowloris waiting to happen.",
  },
  {
    id: "R008",
    severity: "low",
    title: "Example marker suggests fixture, not live service",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (PROTO|SERVICE)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking exposures that tests never exercise.",
  },
];

export function auditText(text) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text };
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "grpccheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `grpccheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
