-- ============================================================================
-- AgentFlow — Proton Schema Initialization (Enterprise)
-- Creates streaming tables and materialized views with retention policies
-- ============================================================================

-- Agent traces stream (append-only, immutable log)
-- Retention: 10 GB max / 30-day TTL
CREATE STREAM IF NOT EXISTS agent_traces (
    id                  string,
    timestamp           datetime64(3),
    agent_id            string,
    agent_name          string,
    session_id          string,
    action              string,
    status              string,
    details             string,
    is_malicious        bool,
    token_usage         uint32,
    cost                float64,
    latency_ms          uint32,
    model               string,
    tags                array(string),
    ingested_at         datetime64(3) DEFAULT now64(3)
)
SETTINGS logstore_retention_bytes = 10737418240,
         logstore_retention_ms = 2592000000;

-- Audit log stream (compliance, forensics)
CREATE STREAM IF NOT EXISTS audit_log (
    id                  string,
    timestamp           datetime64(3) DEFAULT now64(3),
    user_id             string,
    user_email          string,
    user_role           string,
    action              string,
    resource            string,
    details             string,
    ip_address          string,
    user_agent          string
)
SETTINGS logstore_retention_bytes = 5368709120,
         logstore_retention_ms = 7776000000;

-- Security alerts (materialized from malicious traces)
CREATE MATERIALIZED VIEW IF NOT EXISTS security_alerts AS
SELECT
    id,
    timestamp,
    agent_id,
    agent_name,
    action,
    details,
    status,
    CASE
        WHEN details ILIKE '%rm -rf%' OR details ILIKE '%drop%' OR details ILIKE '%delete%' THEN 'critical'
        WHEN details ILIKE '%.env%' OR details ILIKE '%password%' OR details ILIKE '%secret%' THEN 'high'
        WHEN details ILIKE '%curl%' OR details ILIKE '%wget%' OR details ILIKE '%sudo%' THEN 'medium'
        ELSE 'low'
    END AS severity,
    CASE
        WHEN details ILIKE '%.env%' OR details ILIKE '%password%' OR details ILIKE '%secret%' OR details ILIKE '%api_key%' THEN 'Secrets Access'
        WHEN details ILIKE '%curl%' OR details ILIKE '%wget%' OR details ILIKE '%http%' OR details ILIKE '%exfil%' THEN 'Data Exfiltration'
        WHEN details ILIKE '%rm %' OR details ILIKE '%chmod%' OR details ILIKE '%sudo%' THEN 'Shell Execution'
        WHEN details ILIKE '%0.0.0.0%' OR details ILIKE '%connect%' OR details ILIKE '%socket%' THEN 'Network Egress'
        ELSE 'File System Access'
    END AS category,
    status = 'failed' AS blocked,
    false AS resolved
FROM agent_traces
WHERE is_malicious = true;

-- Real-time agent stats (tumbling window aggregation)
CREATE MATERIALIZED VIEW IF NOT EXISTS agent_stats_1m AS
SELECT
    window_start,
    window_end,
    agent_id,
    count() AS trace_count,
    sum(token_usage) AS total_tokens,
    sum(cost) AS total_cost,
    count_if(is_malicious) AS malicious_count,
    avg(latency_ms) AS avg_latency
FROM tumble(agent_traces, timestamp, INTERVAL 1 MINUTE)
GROUP BY window_start, window_end, agent_id;

-- Token velocity (per-second aggregation for live charts)
CREATE MATERIALIZED VIEW IF NOT EXISTS token_velocity AS
SELECT
    window_start AS ts,
    sum(token_usage) AS tokens,
    sum(cost) AS cost,
    count() AS trace_count
FROM tumble(agent_traces, timestamp, INTERVAL 1 SECOND)
GROUP BY window_start;

-- Security score per category (sliding window)
CREATE MATERIALIZED VIEW IF NOT EXISTS security_scores AS
SELECT
    window_start,
    CASE
        WHEN details ILIKE '%.env%' OR details ILIKE '%password%' OR details ILIKE '%secret%' THEN 'Secrets Access'
        WHEN details ILIKE '%curl%' OR details ILIKE '%wget%' OR details ILIKE '%http%' THEN 'Data Exfiltration'
        WHEN details ILIKE '%rm %' OR details ILIKE '%chmod%' OR details ILIKE '%sudo%' THEN 'Shell Execution'
        WHEN details ILIKE '%0.0.0.0%' OR details ILIKE '%connect%' OR details ILIKE '%socket%' THEN 'Network Egress'
        ELSE 'File System Access'
    END AS category,
    count() AS event_count
FROM tumble(agent_traces, timestamp, INTERVAL 5 MINUTE)
WHERE is_malicious = true
GROUP BY window_start, category;
