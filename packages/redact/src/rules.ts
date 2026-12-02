export type Severity = "high" | "medium" | "low";

export interface Rule {
  id: string;
  description: string;
  severity: Severity;
  /** Must be global (`g`). Capture group 1, when present, is the part that gets redacted. */
  re: RegExp;
  /** Optional extra check on the matched secret to cut false positives. */
  validate?: (match: string) => boolean;
}

export const ENGINE = "baton-redact/0.1";

/**
 * Built-in detectors. Patterns are adapted from public secret-scanning rule sets
 * (gitleaks, MIT) and tuned for prose + logs rather than source files.
 */
export const BUILTIN_RULES: Rule[] = [
  { id: "private-key", description: "PEM private key block", severity: "high",
    re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|$)/g },
  { id: "aws-access-key-id", description: "AWS access key id", severity: "high", re: /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g },
  { id: "aws-secret-access-key", description: "AWS secret access key assignment", severity: "high",
    re: /aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b/gi },
  { id: "github-token", description: "GitHub token", severity: "high", re: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b/g },
  { id: "github-fine-grained-pat", description: "GitHub fine-grained PAT", severity: "high", re: /\b(github_pat_[A-Za-z0-9_]{82})\b/g },
  { id: "gitlab-token", description: "GitLab token", severity: "high", re: /\b(glpat-[A-Za-z0-9_-]{20,})\b/g },
  { id: "slack-token", description: "Slack token", severity: "high", re: /\b(xox[abposr]-[A-Za-z0-9-]{10,})\b/g },
  { id: "slack-webhook", description: "Slack incoming webhook", severity: "high",
    re: /(https:\/\/hooks\.slack\.com\/(?:services|workflows)\/[A-Za-z0-9+/]{20,})/g },
  { id: "stripe-key", description: "Stripe secret/restricted key", severity: "high", re: /\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b/g },
  { id: "anthropic-api-key", description: "Anthropic API key", severity: "high", re: /\b(sk-ant-[A-Za-z0-9_-]{20,})\b/g },
  { id: "openai-api-key", description: "OpenAI API key", severity: "high", re: /\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})\b/g },
  { id: "google-api-key", description: "Google API key", severity: "high", re: /\b(AIza[0-9A-Za-z_-]{35})\b/g },
  { id: "gcp-service-account", description: "GCP service account private key JSON", severity: "high", re: /("private_key_id"\s*:\s*"[0-9a-f]{40}")/g },
  { id: "azure-storage-key", description: "Azure storage account key", severity: "high", re: /AccountKey=([A-Za-z0-9+/=]{88})/g },
  { id: "npm-token", description: "npm access token", severity: "high", re: /\b(npm_[A-Za-z0-9]{36})\b/g },
  { id: "pypi-token", description: "PyPI upload token", severity: "high", re: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b/g },
  { id: "sendgrid-key", description: "SendGrid API key", severity: "high", re: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g },
  { id: "twilio-key", description: "Twilio API key", severity: "high", re: /\b(SK[0-9a-fA-F]{32})\b/g },
  { id: "datadog-key", description: "Datadog API/app key assignment", severity: "high", re: /(?:dd|datadog)_?(?:api|app)_?key["']?\s*[:=]\s*["']?([a-f0-9]{32,40})\b/gi },
  { id: "jwt", description: "JSON Web Token", severity: "high", re: /\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g },
  { id: "connection-string", description: "URI with embedded credentials", severity: "high",
    re: /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]+:([^\s@/]{3,})@[^\s]+/gi,
    validate: (v) => !/^(?:\*+|x+|<[^>]+>|\$\{?[A-Za-z_]+\}?|password|pass|secret)$/i.test(v) },
  { id: "bearer-token", description: "Authorization bearer/basic header", severity: "high",
    re: /\bauthorization["']?\s*[:=]\s*["']?(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{12,})/gi },
  { id: "password-assignment", description: "password/secret assignment", severity: "high",
    re: /\b(?:password|passwd|pwd|secret|client_secret|api_key|apikey|access_token|auth_token)["']?\s*[:=]\s*["']?([^\s"',;]{6,})/gi,
    validate: (v) => !/^(?:\*+|x+|<[^>]+>|\$\{?[A-Z_]+\}?|\[REDACTED[^\]]*\]|changeme|password|null|none|true|false|redacted|example)$/i.test(v) },
  { id: "email", description: "Email address", severity: "medium", re: /\b([A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})\b/g,
    validate: (v) => !/@(?:example\.(?:com|org|net)|users\.noreply\.github\.com|noreply\.)/i.test(v) },
  { id: "credit-card", description: "Payment card number", severity: "high", re: /\b((?:\d[ -]?){13,19})\b/g, validate: luhn },
  { id: "us-ssn", description: "US social security number", severity: "high", re: /\b(\d{3}-\d{2}-\d{4})\b/g,
    validate: (v) => !/^(000|666|9\d\d)/.test(v) },
  { id: "phone-number", description: "Phone number (E.164 or NANP)", severity: "low",
    re: /(?<![\w.])(\+\d{1,3}[ .-]?\(?\d{2,4}\)?[ .-]?\d{3,4}[ .-]?\d{3,4})(?![\w.])/g },
  { id: "ipv4-private", description: "Private IPv4 address", severity: "low",
    re: /\b((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3})\b/g },
];

function luhn(raw: string): boolean {
  const digits = raw.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  return sum % 10 === 0;
}

export function shannonEntropy(s: string): number {
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Catches unknown token formats: long, mixed-alphabet, high-entropy strings. Hex digests (≤4 bits/char) pass. */
export const ENTROPY_RULE: Rule = {
  id: "high-entropy-string",
  description: "High-entropy string that looks like a credential",
  severity: "medium",
  re: /(?<![A-Za-z0-9+/_-])([A-Za-z0-9+/_-]{32,}={0,2})(?![A-Za-z0-9+/_-])/g,
  validate: (v) =>
    /[a-z]/.test(v) && /[A-Z]/.test(v) && /\d/.test(v) && !/^[A-Za-z]+$/.test(v) && !v.includes("REDACTED") && shannonEntropy(v) >= 4.3,
};
