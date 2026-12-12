import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `credentials = grpc.ssl_server_credentials([(key, cert)]);
server = grpc.server(futures.ThreadPoolExecutor(), options=[("grpc.max_receive_message_length", 8 * 1024 * 1024)]);
server.add_secure_port("0.0.0.0:443", credentials);
interceptor = AuthInterceptor();
server.add_generic_rpc_handlers((svc,))`;

test("a guarded service produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("R001 flags plaintext listeners", () => {
  assert.equal(hit(`server.add_insecure_port("0.0.0.0:50051") # h2c`, "R001"), 1);
  assert.equal(hit(clean(), "R001"), 0);
});

test("R002 flags reflection", () => {
  assert.equal(hit(`reflection.enable_server_reflection(services, server)`, "R002"), 1);
  assert.equal(hit(clean(), "R002"), 0);
});

test("R003 flags unauthenticated mutating RPCs", () => {
  assert.equal(hit(`def CreateOrder(self, request, context):\n    return db.save(request)`, "R003"), 1);
  assert.equal(hit(clean(), "R003"), 0);
});

test("R004 flags unbounded servers", () => {
  assert.equal(hit(`server = grpc.server(pool)`, "R004"), 1);
  assert.equal(hit(clean(), "R004"), 0);
});

test("R005 flags open health checks", () => {
  assert.equal(hit(`health_pb2_grpc.add_HealthServicer_to_server(Health(), server)`, "R005"), 1);
  assert.equal(hit(clean(), "R005"), 0);
});

test("R006 flags verbose errors", () => {
  assert.equal(hit(`context.set_details(traceback.format_exc())`, "R006"), 1);
  assert.equal(hit(clean(), "R006"), 0);
});

test("R007 flags streams without flow control", () => {
  assert.equal(hit(`rpc StreamUpdates(stream Update) returns (stream Ack);`, "R007"), 1);
  assert.equal(hit(clean(), "R007"), 0);
});

test("R008 flags self-declared examples", () => {
  assert.equal(hit(`# EXAMPLE ONLY - DO NOT USE`, "R008"), 1);
  assert.equal(hit(clean(), "R008"), 0);
});

test("one file can raise several findings", () => {
  const bad = `server.add_insecure_port("0.0.0.0:50051")\nreflection.enable_server_reflection(s, server)\n# EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("R001"));
  assert.ok(rules.includes("R002"));
  assert.ok(rules.includes("R008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`server.add_insecure_port("x:1")`));
  assert.match(text, /R001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["R001", "R002", "R003", "R004", "R005", "R006", "R007", "R008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
