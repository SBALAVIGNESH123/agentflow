// ============================================================================
// AgentFlow — API Integration Tests
// Run: node tests/api.test.mjs
// Requires: Next.js dev server running on port 3000
// ============================================================================

const BASE = process.env.TEST_URL || "http://localhost:3000";
let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    console.log(`  ✅ ${message}`);
    passed++;
  } else {
    console.error(`  ❌ FAIL: ${message}`);
    failed++;
  }
}

async function fetchJSON(path, options = {}) {
  const res = await fetch(`${BASE}${path}`, options);
  const body = await res.json();
  return { status: res.status, body };
}

// ============================================================================
// Test: Health Check
// ============================================================================
async function testHealth() {
  console.log("\n── Health Check ──────────────────────────────────");
  const { status, body } = await fetchJSON("/api/health");
  assert(status === 200, "GET /api/health returns 200");
  assert(body.status === "healthy", "Status is 'healthy'");
  assert(typeof body.uptime_seconds === "number", "Returns uptime_seconds");
  assert(body.service === "agentflow", "Service name is 'agentflow'");
  assert(typeof body.traces_stored === "number", "Returns traces_stored count");
}

// ============================================================================
// Test: Ingest — Valid Trace
// ============================================================================
async function testIngestValid() {
  console.log("\n── Ingest: Valid Trace ───────────────────────────");
  const { status, body } = await fetchJSON("/api/ingest", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      agent_id: "test-agent-1",
      agent_name: "Test Agent",
      action: "tool_call",
      details: "read_file src/index.ts",
      token_usage: 100,
      model: "gpt-4o",
      latency_ms: 42,
    }),
  });
  assert(status === 200, "POST /api/ingest returns 200");
  assert(body.success === true, "Response has success: true");
  assert(typeof body.trace_id === "string", "Returns a trace_id");
  assert(body.trace_id.startsWith("trace-"), "trace_id starts with 'trace-'");
  assert(typeof body.total === "number", "Returns total count");
}

// ============================================================================
// Test: Ingest — Malicious Trace
// ============================================================================
async function testIngestMalicious() {
  console.log("\n── Ingest: Malicious Trace ──────────────────────");
  const { status, body } = await fetchJSON("/api/ingest", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      agent_id: "test-agent-1",
      agent_name: "Test Agent",
      action: "tool_call",
      status: "failed",
      details: "cat .env.production",
      is_malicious: true,
      token_usage: 8,
    }),
  });
  assert(status === 200, "Malicious trace accepted (200)");
  assert(body.success === true, "Malicious trace ingested successfully");
}

// ============================================================================
// Test: Ingest — Missing Required Fields
// ============================================================================
async function testIngestMissingFields() {
  console.log("\n── Ingest: Missing Fields ───────────────────────");
  const { status, body } = await fetchJSON("/api/ingest", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ agent_id: "test" }),  // missing 'details'
  });
  assert(status === 400, "Missing fields returns 400");
  assert(body.success === false, "Response has success: false");
  assert(body.error.includes("Missing required"), "Error mentions missing fields");
}

// ============================================================================
// Test: Ingest — Invalid JSON
// ============================================================================
async function testIngestInvalidJSON() {
  console.log("\n── Ingest: Invalid JSON ─────────────────────────");
  const res = await fetch(`${BASE}/api/ingest`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "not-json{{{",
  });
  const body = await res.json();
  assert(res.status === 400, "Invalid JSON returns 400");
  assert(body.success === false, "Response has success: false");
}

// ============================================================================
// Test: Stats Endpoint
// ============================================================================
async function testStats() {
  console.log("\n── Stats Endpoint ───────────────────────────────");
  const { status, body } = await fetchJSON("/api/stats");
  assert(status === 200, "GET /api/stats returns 200");
  assert(typeof body.dashboard === "object", "Response includes dashboard");
  assert(typeof body.dashboard.active_agents === "number", "Dashboard has active_agents");
  assert(typeof body.dashboard.total_tokens === "number", "Dashboard has total_tokens");
  assert(typeof body.dashboard.security_score === "number", "Dashboard has security_score");
  assert(Array.isArray(body.agents), "Response includes agents array");
  assert(Array.isArray(body.security_metrics), "Response includes security_metrics array");
  assert(Array.isArray(body.alerts), "Response includes alerts array");
  assert(Array.isArray(body.time_series), "Response includes time_series array");
  assert(Array.isArray(body.traces), "Response includes traces array");
}

// ============================================================================
// Test: Traces Endpoint with Filtering
// ============================================================================
async function testTraces() {
  console.log("\n── Traces Endpoint ──────────────────────────────");
  const { status, body } = await fetchJSON("/api/traces");
  assert(status === 200, "GET /api/traces returns 200");
  assert(Array.isArray(body.traces), "Response has traces array");
  assert(typeof body.total === "number", "Response has total count");
  assert(typeof body.has_more === "boolean", "Response has has_more flag");

  // Filter by agent
  const { body: filtered } = await fetchJSON("/api/traces?agent_id=test-agent-1");
  assert(
    filtered.traces.every((t) => t.agent_id === "test-agent-1"),
    "Filtering by agent_id works"
  );

  // Filter malicious only
  const { body: malFiltered } = await fetchJSON("/api/traces?malicious=true");
  assert(
    malFiltered.traces.every((t) => t.is_malicious === true),
    "Filtering by malicious=true works"
  );
}

// ============================================================================
// Test: Stats reflect ingested data
// ============================================================================
async function testStatsReflectData() {
  console.log("\n── Stats Reflect Ingested Data ──────────────────");
  const { body } = await fetchJSON("/api/stats");
  assert(body.dashboard.anomaly_count > 0, "Anomaly count > 0 after malicious ingest");
  assert(body.dashboard.blocked_count > 0, "Blocked count > 0 after failed malicious trace");
  assert(body.alerts.length > 0, "Alerts generated from malicious traces");

  const testAgentAlerts = body.alerts.filter((a) => a.agent_id === "test-agent-1");
  assert(testAgentAlerts.length > 0, "Alert exists for test-agent-1");

  const secretsAlert = testAgentAlerts.find((a) => a.category === "Secrets Access");
  assert(secretsAlert !== undefined, "Alert categorized as 'Secrets Access'");
  assert(secretsAlert.severity === "high", "Severity classified as 'high' for .env access");
}

// ============================================================================
// Test: Security Metrics
// ============================================================================
async function testSecurityMetrics() {
  console.log("\n── Security Metrics ─────────────────────────────");
  const { body } = await fetchJSON("/api/stats");
  const metrics = body.security_metrics;
  assert(metrics.length === 5, "5 security categories returned");

  const categories = metrics.map((m) => m.category);
  assert(categories.includes("File System Access"), "Includes File System Access");
  assert(categories.includes("Secrets Access"), "Includes Secrets Access");
  assert(categories.includes("Data Exfiltration"), "Includes Data Exfiltration");
  assert(categories.includes("Shell Execution"), "Includes Shell Execution");
  assert(categories.includes("Network Egress"), "Includes Network Egress");

  for (const m of metrics) {
    assert(typeof m.score === "number" && m.score >= 0 && m.score <= 100, `${m.category} score in [0,100]`);
    assert(["safe", "warning", "critical"].includes(m.status), `${m.category} has valid status`);
  }
}

// ============================================================================
// Test: Pagination
// ============================================================================
async function testPagination() {
  console.log("\n── Pagination ───────────────────────────────────");
  const { body: page1 } = await fetchJSON("/api/traces?limit=5&offset=0");
  assert(page1.traces.length <= 5, "Limit=5 returns at most 5 traces");

  const { body: page2 } = await fetchJSON("/api/traces?limit=5&offset=5");
  if (page1.total > 5) {
    assert(page2.traces.length > 0, "Offset=5 returns next page");
    assert(page2.traces[0].id !== page1.traces[0].id, "Pages contain different traces");
  } else {
    assert(true, "Not enough data for multi-page test (OK)");
  }
}

// ============================================================================
// Runner
// ============================================================================
async function runTests() {
  console.log("═══════════════════════════════════════════════════════════");
  console.log("  AgentFlow — API Integration Tests");
  console.log(`  Target: ${BASE}`);
  console.log("═══════════════════════════════════════════════════════════");

  try {
    await testHealth();
    await testIngestValid();
    await testIngestMalicious();
    await testIngestMissingFields();
    await testIngestInvalidJSON();
    await testStats();
    await testTraces();
    await testStatsReflectData();
    await testSecurityMetrics();
    await testPagination();
  } catch (err) {
    console.error(`\n💥 Test runner error: ${err.message}`);
    console.error("   Is the Next.js dev server running? (npm run dev)");
    failed++;
  }

  console.log("\n═══════════════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════\n");

  process.exit(failed > 0 ? 1 : 0);
}

runTests();
