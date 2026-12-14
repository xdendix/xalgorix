import { Badge } from "@/components/ui/badge";

const CLASS_LABELS: Record<string, string> = {
  "auth-bypass": "Auth Bypass",
  "access-control": "Broken Access Control",
  bola: "BOLA",
  bfla: "BFLA",
  csrf: "CSRF",
  idor: "IDOR",
  lfi: "Path Traversal",
  rce: "RCE",
  sqli: "SQLi",
  ssrf: "SSRF",
  ssti: "SSTI",
  xss: "XSS",
  xxe: "XXE",
};

export function FindingClassBadge({ vulnClass }: { vulnClass?: string }) {
  const normalized = vulnClass?.trim().toLowerCase();
  if (!normalized) return null;

  const label =
    CLASS_LABELS[normalized] ??
    normalized.replace(/[-_]+/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());

  return (
    <Badge
      variant="outline"
      className="text-[10px] text-violet-700 dark:text-violet-300 border-violet-400/30"
      title={`Backend vulnerability class: ${normalized}`}
    >
      {label}
    </Badge>
  );
}
