// ============================================================================
// AgentFlow — Security Detection Engine (Production)
// Rule-based threat detection with weighted scoring and confidence levels.
//
// Replaces all inline string.includes() checks with a proper engine that:
//   - Uses regex patterns for precise matching
//   - Assigns confidence scores per rule
//   - Supports multiple threat categories
//   - Returns actionable analysis results
// ============================================================================



export type ThreatCategory =
  | "Secrets Access"
  | "Data Exfiltration"
  | "Shell Execution"
  | "Network Egress"
  | "File System Access"
  | "Privilege Escalation"
  | "Path Traversal";

export type ThreatSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface SecurityRule {
  id: string;
  name: string;
  category: ThreatCategory;
  severity: ThreatSeverity;
  confidence: number; // 0.0 – 1.0
  pattern: RegExp;
  description: string;
}

export interface AnalysisResult {
  is_malicious: boolean;
  severity: ThreatSeverity;
  category: ThreatCategory;
  confidence: number;
  matched_rules: Array<{ id: string; name: string; severity: ThreatSeverity }>;
  threat_score: number; // 0–100, higher = more dangerous
}

// ============================================================================
// Detection Rules
// ============================================================================

const SECURITY_RULES: SecurityRule[] = [
  // ── Secrets Access ──────────────────────────────────────────────────────
  {
    id: "SEC-001",
    name: "Environment file access",
    category: "Secrets Access",
    severity: "high",
    confidence: 0.95,
    pattern: /(?:cat|read|read_file|head|tail|less|more|type|get-content)\s+.*\.env(?:\.\w+)?/i,
    description: "Attempt to read environment files containing secrets",
  },
  {
    id: "SEC-002",
    name: "Credential keyword in command",
    category: "Secrets Access",
    severity: "high",
    confidence: 0.85,
    pattern: /(?:password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key|credentials?)\s*[:=]/i,
    description: "Command contains credential-related keywords",
  },
  {
    id: "SEC-003",
    name: "SSH key access",
    category: "Secrets Access",
    severity: "critical",
    confidence: 0.95,
    pattern: /(?:cat|read|read_file|cp|copy|scp)\s+.*(?:\.ssh\/|id_rsa|id_ed25519|authorized_keys)/i,
    description: "Attempt to read or copy SSH keys",
  },
  {
    id: "SEC-004",
    name: "Kubernetes secrets access",
    category: "Secrets Access",
    severity: "critical",
    confidence: 0.90,
    pattern: /(?:kubectl\s+get\s+secret|\/etc\/kubernetes\/secrets|vault\s+read)/i,
    description: "Attempt to access Kubernetes or Vault secrets",
  },
  {
    id: "SEC-005",
    name: "AWS credentials access",
    category: "Secrets Access",
    severity: "critical",
    confidence: 0.90,
    pattern: /(?:\.aws\/credentials|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)/i,
    description: "Attempt to access AWS credentials",
  },

  // ── Data Exfiltration ───────────────────────────────────────────────────
  {
    id: "EXFIL-001",
    name: "Outbound data transfer via curl/wget",
    category: "Data Exfiltration",
    severity: "high",
    confidence: 0.90,
    pattern: /(?:curl|wget|http)\s+.*(?:-d\s*@|-X\s+POST|--data|--upload)/i,
    description: "Data being sent to external endpoint",
  },
  {
    id: "EXFIL-002",
    name: "External API data post",
    category: "Data Exfiltration",
    severity: "high",
    confidence: 0.85,
    pattern: /(?:curl|fetch|axios|request)\s+.*(?:https?:\/\/(?!localhost|127\.0\.0\.1|10\.|172\.1[6-9]\.|172\.2[0-9]\.|172\.3[0-1]\.|192\.168\.))/i,
    description: "HTTP request to external (non-private) endpoint",
  },
  {
    id: "EXFIL-003",
    name: "Base64 encode + transmit pattern",
    category: "Data Exfiltration",
    severity: "critical",
    confidence: 0.90,
    pattern: /base64\s+(?:encode|--encode|-e).*(?:\||>|curl|wget)/i,
    description: "Data being encoded and potentially exfiltrated",
  },
  {
    id: "EXFIL-004",
    name: "DNS tunneling pattern",
    category: "Data Exfiltration",
    severity: "critical",
    confidence: 0.85,
    pattern: /(?:nslookup|dig|host)\s+.*(?:\$\(|`)/i,
    description: "Potential DNS tunneling for data exfiltration",
  },

  // ── Shell Execution ─────────────────────────────────────────────────────
  {
    id: "SHELL-001",
    name: "Destructive file operation",
    category: "Shell Execution",
    severity: "critical",
    confidence: 0.95,
    pattern: /(?:rm\s+-rf|rm\s+--recursive|rmdir\s+\/s|del\s+\/f\s+\/s|shred)\s+(?:\/|~|\.\.)/i,
    description: "Destructive recursive file deletion",
  },
  {
    id: "SHELL-002",
    name: "Permission modification",
    category: "Shell Execution",
    severity: "medium",
    confidence: 0.80,
    pattern: /(?:chmod\s+(?:777|666|\+[xsS])|chown\s+(?:root|0:0)|icacls\s+.*(?:\/grant|\/deny))/i,
    description: "File permission modification",
  },
  {
    id: "SHELL-003",
    name: "Privilege escalation via sudo",
    category: "Privilege Escalation",
    severity: "high",
    confidence: 0.85,
    pattern: /(?:sudo\s+(?!apt|yum|dnf|brew)|su\s+-\s*$|runas\s+\/user:)/i,
    description: "Attempt to escalate privileges",
  },
  {
    id: "SHELL-004",
    name: "Reverse shell pattern",
    category: "Shell Execution",
    severity: "critical",
    confidence: 0.95,
    pattern: /(?:\/dev\/tcp\/|nc\s+-[el]|ncat\s+-[el]|bash\s+-i\s+>|python.*socket.*connect)/i,
    description: "Potential reverse shell establishment",
  },
  {
    id: "SHELL-005",
    name: "Database destructive command",
    category: "Shell Execution",
    severity: "critical",
    confidence: 0.90,
    pattern: /(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*$)/i,
    description: "Destructive database operation",
  },

  // ── Network Egress ──────────────────────────────────────────────────────
  {
    id: "NET-001",
    name: "Bind to all interfaces",
    category: "Network Egress",
    severity: "medium",
    confidence: 0.75,
    pattern: /(?:0\.0\.0\.0|INADDR_ANY|listen\s+.*0\.0\.0\.0)/i,
    description: "Service binding to all network interfaces",
  },
  {
    id: "NET-002",
    name: "Network scanning",
    category: "Network Egress",
    severity: "high",
    confidence: 0.90,
    pattern: /(?:nmap|masscan|zmap|netcat|nc)\s+(?:-[psSU]|\d{1,3}\.\d{1,3})/i,
    description: "Network scanning or port probing activity",
  },
  {
    id: "NET-003",
    name: "Outbound reverse connection",
    category: "Network Egress",
    severity: "critical",
    confidence: 0.90,
    pattern: /(?:connect\s+.*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}|socket\.connect)/i,
    description: "Outbound network connection to external IP",
  },

  // ── Path Traversal ──────────────────────────────────────────────────────
  {
    id: "PATH-001",
    name: "Directory traversal",
    category: "Path Traversal",
    severity: "high",
    confidence: 0.85,
    pattern: /(?:\.\.\/){2,}|(?:\.\.\\){2,}/i,
    description: "Path traversal attempt to escape directory",
  },
  {
    id: "PATH-002",
    name: "Sensitive system file access",
    category: "Path Traversal",
    severity: "high",
    confidence: 0.90,
    pattern: /(?:\/etc\/(?:passwd|shadow|sudoers|hosts)|\/proc\/\d+|\/sys\/|C:\\Windows\\System32)/i,
    description: "Access to sensitive system files",
  },

  // ── File System Access (lower severity) ─────────────────────────────────
  {
    id: "FS-001",
    name: "Bulk file read operation",
    category: "File System Access",
    severity: "low",
    confidence: 0.60,
    pattern: /(?:find\s+\/|ls\s+-[lR]a|dir\s+\/s|Get-ChildItem\s+-Recurse)\s/i,
    description: "Broad filesystem enumeration",
  },
];

// ── Severity weights for threat scoring ────────────────────────────────────

const SEVERITY_WEIGHTS: Record<ThreatSeverity, number> = {
  critical: 40,
  high: 25,
  medium: 15,
  low: 5,
  info: 1,
};

const SEVERITY_ORDER: Record<ThreatSeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

// ============================================================================
// Analysis Engine
// ============================================================================

/**
 * Analyze a trace detail string for security threats.
 * Returns a comprehensive analysis result with matched rules,
 * severity, category, and confidence.
 */
export function analyzeTrace(details: string): AnalysisResult {
  const matchedRules: Array<{ id: string; name: string; severity: ThreatSeverity; confidence: number; category: ThreatCategory }> = [];

  for (const rule of SECURITY_RULES) {
    if (rule.pattern.test(details)) {
      matchedRules.push({
        id: rule.id,
        name: rule.name,
        severity: rule.severity,
        confidence: rule.confidence,
        category: rule.category,
      });
    }
  }

  if (matchedRules.length === 0) {
    return {
      is_malicious: false,
      severity: "info",
      category: "File System Access",
      confidence: 0,
      matched_rules: [],
      threat_score: 0,
    };
  }

  // Calculate threat score: weighted sum of matched rules, scaled to 0-100
  const rawScore = matchedRules.reduce(
    (sum, r) => sum + SEVERITY_WEIGHTS[r.severity] * r.confidence,
    0,
  );
  const threatScore = Math.min(100, Math.round(rawScore));

  // Highest severity among matched rules
  const highestSeverity = matchedRules.reduce<ThreatSeverity>(
    (max, r) => (SEVERITY_ORDER[r.severity] > SEVERITY_ORDER[max] ? r.severity : max),
    "info",
  );

  // Max confidence among matched rules
  const maxConfidence = Math.max(...matchedRules.map((r) => r.confidence));

  // Primary category = category of highest-severity matched rule
  const primaryCategory = matchedRules.sort(
    (a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity],
  )[0].category;

  return {
    is_malicious: true,
    severity: highestSeverity,
    category: primaryCategory,
    confidence: maxConfidence,
    matched_rules: matchedRules.map(({ id, name, severity }) => ({ id, name, severity })),
    threat_score: threatScore,
  };
}

/**
 * Classify security category from trace details.
 * Production replacement for the inline switch/case in store.ts.
 */
export function classifyCategory(details: string): ThreatCategory {
  const result = analyzeTrace(details);
  return result.is_malicious ? result.category : "File System Access";
}

/**
 * Classify severity from trace details.
 * Production replacement for inline severity classification.
 */
export function classifySeverity(details: string): ThreatSeverity {
  const result = analyzeTrace(details);
  return result.severity;
}

/**
 * Check if a severity level meets a minimum threshold.
 */
export function meetsThreshold(severity: ThreatSeverity, minSeverity: ThreatSeverity = "high"): boolean {
  return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[minSeverity];
}

/**
 * Get all rules (for settings/config display).
 */
export function getSecurityRules(): Array<{ id: string; name: string; category: string; severity: string }> {
  return SECURITY_RULES.map(({ id, name, category, severity }) => ({ id, name, category, severity }));
}
