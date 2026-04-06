// ============================================================================
// AgentFlow — Integration Tests (Production)
// Tests the actual source modules with real imports — verifies the real
// code paths, not re-implementations.
//
// Run: node tests/integration.test.mjs
// No server required — tests modules directly via dynamic import.
// ============================================================================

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

// ============================================================================
// Test: Security Engine (actual module)
// ============================================================================
async function testSecurityEngineModule() {
  console.log("\n── Security Engine (real module) ────────────────");

  // Dynamic import of the compiled module
  const { analyzeTrace, classifyCategory, classifySeverity, meetsThreshold, getSecurityRules } =
    await import("../src/lib/security-engine.ts");

  // Verify rule count
  const rules = getSecurityRules();
  assert(rules.length >= 20, `Has ${rules.length} security rules (expected ≥20)`);

  // Verify categories exist
  const categories = new Set(rules.map(r => r.category));
  assert(categories.has("Secrets Access"), "Rules include Secrets Access category");
  assert(categories.has("Data Exfiltration"), "Rules include Data Exfiltration category");
  assert(categories.has("Shell Execution"), "Rules include Shell Execution category");
  assert(categories.has("Network Egress"), "Rules include Network Egress category");
  assert(categories.has("Path Traversal"), "Rules include Path Traversal category");

  // Test analyzeTrace — malicious
  const malicious = analyzeTrace("cat .env.production");
  assert(malicious.is_malicious === true, "analyzeTrace detects .env access");
  assert(malicious.severity === "high" || malicious.severity === "critical", `Severity is ${malicious.severity}`);
  assert(malicious.category === "Secrets Access", `Category is ${malicious.category}`);
  assert(malicious.confidence > 0.5, `Confidence ${malicious.confidence} > 0.5`);
  assert(malicious.threat_score > 0, `Threat score ${malicious.threat_score} > 0`);
  assert(malicious.matched_rules.length > 0, `Matched ${malicious.matched_rules.length} rules`);

  // Test analyzeTrace — benign
  const benign = analyzeTrace("read_file src/components/Dashboard.tsx");
  assert(benign.is_malicious === false, "analyzeTrace passes benign operations");
  assert(benign.threat_score === 0, "Benign threat score is 0");
  assert(benign.matched_rules.length === 0, "Benign matches 0 rules");

  // Test multi-rule matching
  const multiRule = analyzeTrace("sudo cat /etc/passwd");
  assert(multiRule.matched_rules.length >= 2, `Multi-rule: matched ${multiRule.matched_rules.length} rules`);

  // Test classifyCategory
  assert(classifyCategory("cat .env") === "Secrets Access", "classifyCategory: .env → Secrets Access");
  assert(classifyCategory("normal operation") === "File System Access", "classifyCategory: benign → File System Access");

  // Test classifySeverity
  const sev = classifySeverity("rm -rf /home");
  assert(sev === "critical", `classifySeverity: rm -rf → ${sev}`);

  // Test meetsThreshold
  assert(meetsThreshold("critical", "high") === true, "meetsThreshold: critical ≥ high");
  assert(meetsThreshold("medium", "high") === false, "meetsThreshold: medium < high");
  assert(meetsThreshold("high", "high") === true, "meetsThreshold: high ≥ high");
}

// ============================================================================
// Test: Types Module (actual module)
// ============================================================================
async function testTypesModule() {
  console.log("\n── Types Module (real module) ───────────────────");

  const { computeGrade } = await import("../src/lib/types.ts");

  // Verify grade computation
  const gradeA = computeGrade(95);
  assert(gradeA.letter === "A", `Score 95 → Grade ${gradeA.letter}`);
  assert(gradeA.color.includes("emerald"), `Grade A color is emerald: ${gradeA.color}`);

  const gradeF = computeGrade(10);
  assert(gradeF.letter === "F", `Score 10 → Grade ${gradeF.letter}`);
  assert(gradeF.color.includes("red"), `Grade F color is red: ${gradeF.color}`);

  // Verify all grade boundaries
  assert(computeGrade(90).letter === "A", "Score 90 → A");
  assert(computeGrade(89).letter === "B", "Score 89 → B");
  assert(computeGrade(80).letter === "B", "Score 80 → B");
  assert(computeGrade(79).letter === "C", "Score 79 → C");
  assert(computeGrade(60).letter === "C", "Score 60 → C");
  assert(computeGrade(59).letter === "D", "Score 59 → D");
  assert(computeGrade(40).letter === "D", "Score 40 → D");
  assert(computeGrade(39).letter === "F", "Score 39 → F");

  // Verify classifySecurityCategory was removed
  const typeExports = Object.keys(await import("../src/lib/types.ts"));
  assert(!typeExports.includes("classifySecurityCategory"), "classifySecurityCategory removed from types.ts");
}

// ============================================================================
// Test: RBAC Module (actual module)
// ============================================================================
async function testRBACModule() {
  console.log("\n── RBAC Module (real module) ────────────────────");

  const { hasPermission, getPermissions, findUserByEmail, getRoleDisplay } =
    await import("../src/lib/rbac.ts");

  // Admin has all permissions
  assert(hasPermission("admin", "admin:access"), "Admin has admin:access");
  assert(hasPermission("admin", "audit:read"), "Admin has audit:read");
  assert(hasPermission("admin", "config:write"), "Admin has config:write");
  assert(hasPermission("admin", "users:manage"), "Admin has users:manage");

  // Operator limited
  assert(hasPermission("operator", "dashboard:read"), "Operator can read dashboard");
  assert(hasPermission("operator", "ingest:write"), "Operator can ingest");
  assert(!hasPermission("operator", "admin:access"), "Operator CANNOT admin");
  assert(!hasPermission("operator", "config:write"), "Operator CANNOT write config");

  // Viewer read-only
  assert(hasPermission("viewer", "traces:read"), "Viewer can read traces");
  assert(!hasPermission("viewer", "ingest:write"), "Viewer CANNOT ingest");
  assert(!hasPermission("viewer", "alerts:acknowledge"), "Viewer CANNOT acknowledge");

  // getPermissions returns array
  const adminPerms = getPermissions("admin");
  assert(adminPerms.length === 10, `Admin has ${adminPerms.length} permissions (expected 10)`);
  const viewerPerms = getPermissions("viewer");
  assert(viewerPerms.length === 4, `Viewer has ${viewerPerms.length} permissions (expected 4)`);

  // findUserByEmail
  const admin = findUserByEmail("admin@agentflow.io");
  assert(admin !== undefined, "Default admin user exists");
  assert(admin.role === "admin", "Default admin has admin role");

  assert(findUserByEmail("ADMIN@AGENTFLOW.IO") !== undefined, "Case-insensitive email lookup");
  assert(findUserByEmail("nonexistent@nowhere.com") === undefined, "Nonexistent user returns undefined");

  // getRoleDisplay
  const display = getRoleDisplay("admin");
  assert(display.label === "Admin", "Admin display label");
  assert(display.color.includes("red"), "Admin display color is red");
}

// ============================================================================
// Test: State Store (actual module)
// ============================================================================
async function testStateStoreModule() {
  console.log("\n── State Store (real module) ────────────────────");

  const { stateStore } = await import("../src/lib/state-store.ts");

  // Basic set/get
  await stateStore.set("test:key1", { hello: "world" });
  const val = await stateStore.get("test:key1");
  assert(val !== null, "get returns stored value");
  assert(val.hello === "world", "Stored value matches");

  // has
  assert(await stateStore.has("test:key1") === true, "has returns true for existing key");
  assert(await stateStore.has("test:nonexistent") === false, "has returns false for missing key");

  // delete
  await stateStore.delete("test:key1");
  assert(await stateStore.get("test:key1") === null, "get returns null after delete");

  // TTL expiry
  await stateStore.set("test:ttl", "expires", 1); // 1ms TTL
  await new Promise(r => setTimeout(r, 10)); // wait for expiry
  assert(await stateStore.get("test:ttl") === null, "Expired TTL entry returns null");

  // increment
  const v1 = await stateStore.increment("test:counter", 1);
  assert(v1 === 1, `First increment → ${v1} (expected 1)`);
  const v2 = await stateStore.increment("test:counter", 5);
  assert(v2 === 6, `Second increment(5) → ${v2} (expected 6)`);

  // keys
  await stateStore.set("test:prefix:a", 1);
  await stateStore.set("test:prefix:b", 2);
  const keys = await stateStore.keys("test:prefix:");
  assert(keys.length >= 2, `keys('test:prefix:') found ${keys.length} keys`);

  // size
  const size = await stateStore.size();
  assert(size > 0, `Store size is ${size} (> 0)`);

  // Cleanup
  await stateStore.delete("test:counter");
  await stateStore.delete("test:prefix:a");
  await stateStore.delete("test:prefix:b");
}

// ============================================================================
// Test: Metrics Module (actual module)
// ============================================================================
async function testMetricsModule() {
  console.log("\n── Metrics Module (real module) ─────────────────");

  const { metrics, renderMetrics } = await import("../src/lib/metrics.ts");

  // Verify all expected metrics exist
  const expectedMetrics = [
    "tracesIngestedTotal", "tracesMaliciousTotal", "tracesBlockedTotal",
    "ingestLatencyMs", "alertsDispatchedTotal", "alertsSuppressedTotal",
    "protonQueriesTotal", "protonErrorsTotal", "protonLatencyMs",
    "loginSuccessTotal", "loginFailureTotal", "loginLockoutsTotal",
    "sseConnectionsActive", "rateLimitHitsTotal",
    "securityScansTotal", "securityDetectionsTotal",
  ];

  for (const name of expectedMetrics) {
    assert(metrics[name] !== undefined, `Metric '${name}' exists`);
  }

  // Test counter increment
  const before = metrics.tracesIngestedTotal.get();
  metrics.tracesIngestedTotal.inc();
  assert(metrics.tracesIngestedTotal.get() === before + 1, "Counter inc() works");

  // Test gauge
  metrics.sseConnectionsActive.set(5);
  assert(metrics.sseConnectionsActive.get() === 5, "Gauge set(5) works");
  metrics.sseConnectionsActive.dec();
  assert(metrics.sseConnectionsActive.get() === 4, "Gauge dec() → 4");
  metrics.sseConnectionsActive.set(0);

  // Test histogram
  metrics.ingestLatencyMs.observe(42);

  // Test renderMetrics output
  const output = renderMetrics();
  assert(output.includes("# HELP"), "Rendered metrics contain HELP lines");
  assert(output.includes("# TYPE"), "Rendered metrics contain TYPE lines");
  assert(output.includes("agentflow_traces_ingested_total"), "Rendered metrics contain trace counter");
  assert(output.includes("process_uptime_seconds"), "Rendered metrics contain process uptime");
  assert(output.includes("process_heap_bytes"), "Rendered metrics contain heap usage");
  assert(output.includes("_bucket{le="), "Rendered metrics contain histogram buckets");
}

// ============================================================================
// Test: Logger Module (actual module)
// ============================================================================
async function testLoggerModule() {
  console.log("\n── Logger Module (real module) ──────────────────");

  const { logger } = await import("../src/lib/logger.ts");

  // Verify logger has all expected methods
  assert(typeof logger.debug === "function", "logger.debug is a function");
  assert(typeof logger.info === "function", "logger.info is a function");
  assert(typeof logger.warn === "function", "logger.warn is a function");
  assert(typeof logger.error === "function", "logger.error is a function");

  // Verify they don't throw
  try {
    logger.info("Integration test log", { test: true });
    assert(true, "logger.info() does not throw");
  } catch {
    assert(false, "logger.info() should not throw");
  }
}

// ============================================================================
// Test: Shutdown Module (actual module)
// ============================================================================
async function testShutdownModule() {
  console.log("\n── Shutdown Module (real module) ────────────────");

  const { isDraining } = await import("../src/lib/shutdown.ts");

  assert(typeof isDraining === "function", "isDraining is a function");
  assert(isDraining() === false, "Not draining at startup");
}

// ============================================================================
// Test: Proton Client (actual module — constructor only, no live connection)
// ============================================================================
async function testProtonClientModule() {
  console.log("\n── Proton Client (real module) ──────────────────");

  const { protonClient } = await import("../src/lib/proton.ts");

  assert(protonClient !== null, "protonClient singleton exists");
  assert(typeof protonClient.query === "function", "protonClient.query is a function");
  assert(typeof protonClient.insert === "function", "protonClient.insert is a function");
  assert(typeof protonClient.execute === "function", "protonClient.execute is a function");
  assert(typeof protonClient.ping === "function", "protonClient.ping is a function");
  assert(typeof protonClient.isHealthy === "boolean", "protonClient.isHealthy is boolean");
  assert(typeof protonClient.circuitState === "string", "protonClient.circuitState is string");
  assert(protonClient.circuitState === "CLOSED", "Circuit breaker starts CLOSED");

  const stats = protonClient.getCircuitBreakerStats();
  assert(stats.state === "CLOSED", "CB stats show CLOSED");
  assert(stats.consecutiveFailures === 0, "CB has 0 failures at start");
}

// ============================================================================
// Test: Store Module (actual module — memory mode)
// ============================================================================
async function testStoreModule() {
  console.log("\n── Store Module (real module, memory mode) ──────");

  const { traceStore } = await import("../src/lib/store.ts");

  assert(traceStore !== null, "traceStore singleton exists");

  // Verify interface methods exist
  const methods = ["push", "getAll", "getRecent", "getByAgent", "getMalicious",
    "getFiltered", "count", "getAlerts", "getAlertStats", "getAgentSummaries",
    "getSecurityMetrics", "getDashboardStats", "getTimeSeries"];

  for (const method of methods) {
    assert(typeof traceStore[method] === "function", `traceStore.${method}() exists`);
  }

  // Test push + count (memory mode has pre-seeded data)
  const initialCount = await traceStore.count();
  assert(initialCount > 0, `Store has ${initialCount} pre-seeded traces`);

  // Push a test trace
  await traceStore.push({
    id: "integration-test-1",
    timestamp: new Date().toISOString(),
    agent_id: "test-agent",
    agent_name: "Integration Test",
    session_id: "test-session",
    action: "tool_call",
    status: "success",
    details: "Integration test trace",
    is_malicious: false,
    token_usage: 100,
    cost: 0.002,
    latency_ms: 50,
    model: "test-model",
    tags: ["test"],
    ingested_at: new Date().toISOString(),
  });

  const newCount = await traceStore.count();
  assert(newCount === initialCount + 1, `Count increased from ${initialCount} to ${newCount}`);

  // Test getRecent
  const recent = await traceStore.getRecent(5);
  assert(recent.length <= 5, `getRecent(5) returned ${recent.length} traces`);

  // Test getByAgent
  const agentTraces = await traceStore.getByAgent("test-agent");
  assert(agentTraces.length >= 1, `getByAgent found ${agentTraces.length} traces`);

  // Test getDashboardStats
  const stats = await traceStore.getDashboardStats();
  assert(stats.total_traces > 0, `Dashboard shows ${stats.total_traces} traces`);
  assert(typeof stats.security_score === "number", "Dashboard has security_score");
  assert(typeof stats.active_agents === "number", "Dashboard has active_agents");

  // Test getFiltered
  const filtered = await traceStore.getFiltered({ agent_id: "test-agent", limit: 10 });
  assert(filtered.traces.length >= 1, `Filtered found ${filtered.traces.length} traces`);
  assert(typeof filtered.total === "number", "Filtered has total count");
  assert(typeof filtered.has_more === "boolean", "Filtered has has_more flag");
}

// ============================================================================
// Runner
// ============================================================================
async function runTests() {
  console.log("═══════════════════════════════════════════════════════════");
  console.log("  AgentFlow — Integration Tests (Production)");
  console.log("  Testing actual source modules via real imports");
  console.log("═══════════════════════════════════════════════════════════");

  try {
    await testSecurityEngineModule();
    await testTypesModule();
    await testRBACModule();
    await testStateStoreModule();
    await testMetricsModule();
    await testLoggerModule();
    await testShutdownModule();
    await testProtonClientModule();
    await testStoreModule();
  } catch (err) {
    console.error(`\n💥 Test runner error: ${err.message}`);
    console.error(err.stack);
    failed++;
  }

  console.log("\n═══════════════════════════════════════════════════════════");
  console.log(`  Results: ${passed} passed, ${failed} failed`);
  console.log("═══════════════════════════════════════════════════════════\n");

  process.exit(failed > 0 ? 1 : 0);
}

runTests();
