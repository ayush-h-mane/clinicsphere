/**
 * Static CI Security Guardrail for apps/web (ADR-05, ADR-08, PATCH-F1).
 *
 * Fails the build if frontend source or env templates reference:
 *  - Supabase service_role credentials or direct browser Supabase SDK / PostgREST access
 *  - TanStack Query disk persistence plugins (zero-PHI browser persistence rule)
 *  - Any localStorage / sessionStorage / IndexedDB writes inside production `src/`
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, "..");

const FORBIDDEN_PATTERNS = [
  { name: "service_role reference", regex: /service_role|SUPABASE_SERVICE_ROLE/i },
  { name: "Direct browser Supabase client", regex: /@supabase\/supabase-js/i },
  { name: "Direct PostgREST endpoint", regex: /\/rest\/v1\//i },
  { name: "TanStack Query disk persister", regex: /persistQueryClient|createSyncStoragePersister|createAsyncStoragePersister/i },
  { name: "Browser localStorage access in src", regex: /\blocalStorage\b/ },
  { name: "Browser sessionStorage access in src", regex: /\bsessionStorage\b/ },
  { name: "Browser IndexedDB access in src", regex: /\bindexedDB\b/ },
];

function walkFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "__tests__" || entry.name === "node_modules" || entry.name === "dist") {
        continue;
      }
      walkFiles(full, out);
    } else if (/\.(ts|tsx|js|mjs|json|env|example)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

const filesToScan = [
  ...walkFiles(path.join(webRoot, "src")),
  path.join(webRoot, ".env.example"),
  path.join(webRoot, "package.json"),
].filter((f) => fs.existsSync(f));

const violations = [];
for (const file of filesToScan) {
  const content = fs.readFileSync(file, "utf8");
  const lines = content.split(/\r?\n/);
  lines.forEach((line, idx) => {
    for (const rule of FORBIDDEN_PATTERNS) {
      // Allow comments explaining forbidden patterns inside .env.example ONLY
      if (file.endsWith(".env.example") && line.trim().startsWith("#")) continue;
      if (rule.regex.test(line)) {
        violations.push(`${path.relative(webRoot, file)}:${idx + 1} — ${rule.name}`);
      }
    }
  });
}

if (violations.length > 0) {
  console.error("FRONTEND ZERO-PHI / SECRET SECURITY CHECK FAILED:");
  for (const v of violations) {
    console.error(`  - ${v}`);
  }
  process.exit(1);
}

console.log(`Frontend security check PASSED across ${filesToScan.length} files.`);
