// ============================================================================
// AgentFlow — Webhook Alert Dispatcher
// Sends alerts to Slack, PagerDuty, and generic webhook endpoints
// Enterprise-grade with cooldowns, retry, and non-blocking dispatch
// ============================================================================

import { logger } from "./logger";
import { metrics } from "./metrics";

export type AlertChannel = "slack" | "webhook" | "pagerduty";

export interface AlertPayload {
  id: string;
  timestamp: string;
  agent_id: string;
  agent_name: string;
  severity: string;
  category: string;
  action: string;
  details: string;
  blocked: boolean;
}

interface ChannelConfig {
  type: AlertChannel;
  url: string;
  enabled: boolean;
}

// Cooldown tracking — prevent alert spam per category
const cooldowns = new Map<string, number>();
const COOLDOWN_MS = parseInt(process.env.ALERT_COOLDOWN_MS || "30000", 10);
const MIN_SEVERITY = process.env.ALERT_MIN_SEVERITY || "high";

const SEVERITY_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

function meetsThreshold(severity: string): boolean {
  return (SEVERITY_ORDER[severity] || 0) >= (SEVERITY_ORDER[MIN_SEVERITY] || 0);
}

function isOnCooldown(key: string): boolean {
  const last = cooldowns.get(key);
  if (!last) return false;
  return Date.now() - last < COOLDOWN_MS;
}

function getChannels(): ChannelConfig[] {
  const channels: ChannelConfig[] = [];

  const slackUrl = process.env.SLACK_WEBHOOK_URL || process.env.ALERT_WEBHOOK_URL;
  if (slackUrl) {
    channels.push({ type: "slack", url: slackUrl, enabled: true });
  }

  const webhookUrl = process.env.GENERIC_WEBHOOK_URL;
  if (webhookUrl) {
    channels.push({ type: "webhook", url: webhookUrl, enabled: true });
  }

  const pagerdutyKey = process.env.PAGERDUTY_ROUTING_KEY;
  if (pagerdutyKey) {
    channels.push({
      type: "pagerduty",
      url: "https://events.pagerduty.com/v2/enqueue",
      enabled: true,
    });
  }

  return channels;
}

// ── Slack message formatter ─────────────────────────────────────────────
function formatSlack(alert: AlertPayload): Record<string, unknown> {
  const emoji = alert.severity === "critical" ? "🔴" : alert.severity === "high" ? "🟠" : "🟡";
  const blockedText = alert.blocked ? "✅ BLOCKED" : "⚠️ NOT BLOCKED";

  return {
    text: `${emoji} AgentFlow Security Alert`,
    blocks: [
      {
        type: "header",
        text: { type: "plain_text", text: `${emoji} Security Alert — ${alert.severity.toUpperCase()}` },
      },
      {
        type: "section",
        fields: [
          { type: "mrkdwn", text: `*Agent:*\n\`${alert.agent_id}\`` },
          { type: "mrkdwn", text: `*Category:*\n${alert.category}` },
          { type: "mrkdwn", text: `*Status:*\n${blockedText}` },
          { type: "mrkdwn", text: `*Time:*\n${new Date(alert.timestamp).toLocaleString()}` },
        ],
      },
      {
        type: "section",
        text: { type: "mrkdwn", text: `*Details:*\n\`\`\`${alert.details}\`\`\`` },
      },
      { type: "divider" },
      {
        type: "context",
        elements: [
          { type: "mrkdwn", text: `Alert ID: \`${alert.id}\` | Action: \`${alert.action}\`` },
        ],
      },
    ],
  };
}

// ── Generic webhook formatter ───────────────────────────────────────────
function formatWebhook(alert: AlertPayload): Record<string, unknown> {
  return {
    source: "agentflow",
    version: "1.0",
    event_type: "security_alert",
    ...alert,
  };
}

// ── PagerDuty formatter ─────────────────────────────────────────────────
function formatPagerDuty(alert: AlertPayload): Record<string, unknown> {
  return {
    routing_key: process.env.PAGERDUTY_ROUTING_KEY,
    event_action: "trigger",
    payload: {
      summary: `[AgentFlow] ${alert.severity.toUpperCase()}: ${alert.category} — ${alert.agent_id}`,
      source: "agentflow",
      severity: alert.severity === "critical" ? "critical" : "warning",
      custom_details: {
        agent_id: alert.agent_id,
        details: alert.details,
        blocked: alert.blocked,
        category: alert.category,
      },
    },
  };
}

// ── Dead Letter Queue ────────────────────────────────────────────────────
const MAX_DLQ_SIZE = 100;
const MAX_RETRIES = 3;
const RETRY_BASE_MS = 1000;

interface DLQEntry {
  alert: AlertPayload;
  channel: ChannelConfig;
  error: string;
  failedAt: string;
  attempts: number;
}

const deadLetterQueue: DLQEntry[] = [];

/** Get the dead letter queue contents (for admin API) */
export function getDLQ(): DLQEntry[] {
  return [...deadLetterQueue];
}

/** Retry a specific DLQ entry by index */
export async function retryDLQEntry(index: number): Promise<boolean> {
  const entry = deadLetterQueue[index];
  if (!entry) return false;
  try {
    await sendToChannelOnce(entry.channel, entry.alert);
    deadLetterQueue.splice(index, 1);
    logger.info("DLQ retry succeeded", { alertId: entry.alert.id, channel: entry.channel.type });
    return true;
  } catch {
    return false;
  }
}

/** Retry all DLQ entries */
export async function retryAllDLQ(): Promise<{ succeeded: number; failed: number }> {
  let succeeded = 0;
  let failed = 0;
  // Process in reverse to safely splice
  for (let i = deadLetterQueue.length - 1; i >= 0; i--) {
    const ok = await retryDLQEntry(i);
    if (ok) succeeded++;
    else failed++;
  }
  return { succeeded, failed };
}

// ── Dispatch (single attempt, no retry) ─────────────────────────────────
async function sendToChannelOnce(channel: ChannelConfig, alert: AlertPayload): Promise<void> {
  let body: Record<string, unknown>;

  switch (channel.type) {
    case "slack":
      body = formatSlack(alert);
      break;
    case "pagerduty":
      body = formatPagerDuty(alert);
      break;
    default:
      body = formatWebhook(alert);
  }

  const res = await fetch(channel.url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });

  if (!res.ok) {
    throw new Error(`HTTP ${res.status}: ${await res.text().then((t) => t.slice(0, 100))}`);
  }
}

// ── Dispatch with retry + DLQ ───────────────────────────────────────────
async function sendToChannel(channel: ChannelConfig, alert: AlertPayload): Promise<void> {
  let lastError = "";

  for (let attempt = 1; attempt <= MAX_RETRIES; attempt++) {
    try {
      await sendToChannelOnce(channel, alert);
      logger.info("Alert dispatched", {
        channel: channel.type,
        alertId: alert.id,
        severity: alert.severity,
        attempt,
      });
      return; // success
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
      if (attempt < MAX_RETRIES) {
        const delay = RETRY_BASE_MS * Math.pow(4, attempt - 1); // 1s, 4s, 16s
        logger.warn("Alert dispatch failed, retrying", {
          channel: channel.type,
          alertId: alert.id,
          attempt,
          nextRetryMs: delay,
          error: lastError,
        });
        await new Promise((resolve) => setTimeout(resolve, delay));
      }
    }
  }

  // All retries exhausted — push to DLQ
  logger.error("Alert dispatch permanently failed, pushed to DLQ", {
    channel: channel.type,
    alertId: alert.id,
    error: lastError,
  });

  deadLetterQueue.push({
    alert,
    channel,
    error: lastError,
    failedAt: new Date().toISOString(),
    attempts: MAX_RETRIES,
  });

  // Cap DLQ size
  while (deadLetterQueue.length > MAX_DLQ_SIZE) {
    deadLetterQueue.shift();
  }
}

/**
 * Dispatch an alert to all configured channels.
 * Non-blocking — fire-and-forget with retry + DLQ.
 * Respects severity threshold and cooldown per category.
 */
export function dispatchAlert(alert: AlertPayload): void {
  // Check severity threshold
  if (!meetsThreshold(alert.severity)) return;

  // Check cooldown per category + agent
  const cooldownKey = `${alert.agent_id}:${alert.category}`;
  if (isOnCooldown(cooldownKey)) {
    logger.debug("Alert suppressed (cooldown)", {
      alertId: alert.id,
      category: alert.category,
      agentId: alert.agent_id,
    });
    metrics.alertsSuppressedTotal.inc();
    return;
  }
  cooldowns.set(cooldownKey, Date.now());

  // Get configured channels
  const channels = getChannels();
  if (channels.length === 0) {
    logger.debug("No alert channels configured, skipping dispatch");
    return;
  }

  // Fire-and-forget with retry — don't block the ingestion pipeline
  for (const channel of channels) {
    if (channel.enabled) {
      sendToChannel(channel, alert).catch(() => {});
      metrics.alertsDispatchedTotal.inc();
    }
  }
}

