'use strict';
// Offline static parser and security auditor for supabase/config.toml, *.supabase.toml and supabase.toml.
// Plain JavaScript only: zero Supabase CLI execution, zero network or cloud calls.

const SECRET_KEY_RE = /(?:^|_)(secret|jwt_secret|client_secret|password|pass|api_key|service_role_key|anon_key|private_key|webhook_secret|signing_secret|token)$/i;

function stripInlineComment(raw) {
  let inSingle = false;
  let inDouble = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (escaped) { escaped = false; continue; }
    if (inDouble && ch === '\\') { escaped = true; continue; }
    if (ch === "'" && !inDouble) { inSingle = !inSingle; continue; }
    if (ch === '"' && !inSingle) { inDouble = !inDouble; continue; }
    if (ch === '#' && !inSingle && !inDouble) return raw.slice(0, i).trim();
  }
  return raw.trim();
}

function unquote(v) {
  const s = String(v || '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function parseTomlValue(raw) {
  const s = String(raw || '').trim();
  if (s === 'true') return { type: 'boolean', value: true, display: 'true' };
  if (s === 'false') return { type: 'boolean', value: false, display: 'false' };
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return { type: 'number', value: Number(s), display: s };
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    const val = s.slice(1, -1);
    return { type: 'string', value: val, display: val };
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return { type: 'array', value: [], display: '[]' };
    const items = [];
    let cur = '';
    let inS = false;
    let inD = false;
    for (let i = 0; i < inner.length; i += 1) {
      const ch = inner[i];
      if (ch === "'" && !inD) inS = !inS;
      else if (ch === '"' && !inS) inD = !inD;
      if (ch === ',' && !inS && !inD) {
        if (cur.trim()) items.push(unquote(cur.trim()));
        cur = '';
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) items.push(unquote(cur.trim()));
    return { type: 'array', value: items, display: items.join(', ') };
  }
  return { type: 'string', value: s, display: s };
}

function isEnvReference(val) {
  const s = String(val || '').trim();
  return /^env\([^)]+\)$/i.test(s) || /^\$\{?[A-Z0-9_]+\}?$/.test(s) || s === '' || /^(changeme|placeholder|your[-_]|example)/i.test(s);
}

function sectionCategory(section) {
  if (!section || section === 'root') return 'core';
  if (section.startsWith('api')) return 'api';
  if (section.startsWith('db')) return 'db';
  if (section.startsWith('auth')) return 'auth';
  if (section.startsWith('storage')) return 'storage';
  if (section.startsWith('realtime')) return 'realtime';
  if (section.startsWith('functions') || section.startsWith('edge_runtime')) return 'function';
  if (section.startsWith('studio') || section.startsWith('inbucket') || section.startsWith('analytics')) return 'service';
  return 'config';
}

function parseSupabaseConfig(input, fileName = 'supabase.toml') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);

  const entries = [];
  let currentSection = 'root';
  let multilineKey = null;
  let multilineBuf = '';
  let multilineStart = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const clean = stripInlineComment(rawLine);
    if (!clean) continue;

    if (multilineKey) {
      multilineBuf += ' ' + clean;
      if (clean.includes(']')) {
        const parsed = parseTomlValue(multilineBuf);
        entries.push({
          line: multilineStart,
          section: currentSection,
          key: multilineKey,
          rawValue: multilineBuf,
          parsed,
          raw: `${multilineKey} = ${multilineBuf}`,
        });
        multilineKey = null;
        multilineBuf = '';
      }
      continue;
    }

    const secMatch = clean.match(/^\[\[?([^\]]+)\]\]?$/);
    if (secMatch) {
      currentSection = secMatch[1].trim().replace(/^["']|["']$/g, '');
      continue;
    }

    const kvMatch = clean.match(/^([A-Za-z0-9_.-]+|"[^"]+"|'[^']+')\s*=\s*(.*)$/);
    if (kvMatch) {
      const key = unquote(kvMatch[1].trim());
      const valPart = kvMatch[2].trim();
      if (valPart.startsWith('[') && !valPart.endsWith(']')) {
        multilineKey = key;
        multilineBuf = valPart;
        multilineStart = lineNo;
        continue;
      }
      const parsed = parseTomlValue(valPart);
      entries.push({
        line: lineNo,
        section: currentSection,
        key,
        rawValue: valPart,
        parsed,
        raw: rawLine.trim(),
      });
    }
  }

  const meta = {
    projectId: '(not set)',
    pgVersion: '(default)',
    apiEnabled: 'true',
    realtimeEnabled: 'true',
    storageEnabled: 'true',
    siteUrl: '(not set)',
  };

  const ports = [];
  const schemas = [];
  const bucketsMap = new Map();
  const functionsMap = new Map();
  const oauthMap = new Map();
  const findings = [];

  function addFinding(severity, category, rule, line, target, message) {
    findings.push({ severity, category, rule, line, target, message });
  }

  for (const e of entries) {
    const fullKey = e.section === 'root' ? e.key : `${e.section}.${e.key}`;

    if (e.section === 'root' && e.key === 'project_id') meta.projectId = String(e.parsed.value);
    if (e.section === 'db' && e.key === 'major_version') meta.pgVersion = `PG ${e.parsed.value}`;
    if (e.section === 'api' && e.key === 'enabled') meta.apiEnabled = String(e.parsed.value);
    if (e.section === 'realtime' && e.key === 'enabled') meta.realtimeEnabled = String(e.parsed.value);
    if (e.section === 'storage' && e.key === 'enabled') meta.storageEnabled = String(e.parsed.value);
    if (e.section === 'auth' && e.key === 'site_url') meta.siteUrl = String(e.parsed.value);

    // Ports
    if (/(?:^|_)port$/i.test(e.key) && typeof e.parsed.value === 'number') {
      ports.push({
        line: e.line,
        service: e.section,
        key: e.key,
        port: e.parsed.value,
      });
    }

    // API exposed schemas
    if (e.section === 'api' && (e.key === 'schemas' || e.key === 'extra_search_path') && Array.isArray(e.parsed.value)) {
      for (const sc of e.parsed.value) {
        schemas.push({ line: e.line, kind: e.key, schema: sc });
        if (e.key === 'schemas' && /^(auth|storage|pg_catalog|supabase_functions|vault)$/i.test(sc)) {
          addFinding(
            'warning',
            'api',
            'broad-exposed-schema',
            e.line,
            `api.schemas (${sc})`,
            `Internal schema "${sc}" is exposed via PostgREST api.schemas; restrict api.schemas to application schemas.`
          );
        }
      }
    }

    // Storage buckets: [storage.buckets.<name>]
    const bucketMatch = e.section.match(/^storage\.buckets\.(.+)$/);
    if (bucketMatch) {
      const name = unquote(bucketMatch[1]);
      if (!bucketsMap.has(name)) {
        bucketsMap.set(name, { name, line: e.line, isPublic: false, fileSizeLimit: '(default)', allowedMimeTypes: '(any)' });
      }
      const b = bucketsMap.get(name);
      if (e.key === 'public') {
        b.isPublic = e.parsed.value === true;
        if (b.isPublic) {
          addFinding(
            'warning',
            'storage',
            'public-storage-bucket',
            e.line,
            `storage.buckets.${name}`,
            `Storage bucket "${name}" has public = true; verify RLS policies and ensure no private objects are stored here.`
          );
        }
      } else if (e.key === 'file_size_limit') {
        b.fileSizeLimit = e.parsed.display;
      } else if (e.key === 'allowed_mime_types') {
        b.allowedMimeTypes = e.parsed.display;
      }
    }

    // Edge Functions: [functions.<name>]
    const fnMatch = e.section.match(/^functions\.(.+)$/);
    if (fnMatch) {
      const name = unquote(fnMatch[1]);
      if (!functionsMap.has(name)) {
        functionsMap.set(name, { name, line: e.line, verifyJwt: true, entrypoint: '(default)', enabled: true });
      }
      const fn = functionsMap.get(name);
      if (e.key === 'verify_jwt') {
        fn.verifyJwt = e.parsed.value !== false;
        if (e.parsed.value === false) {
          addFinding(
            'error',
            'functions',
            'edge-function-unverified-jwt',
            e.line,
            `functions.${name}`,
            `Edge Function "${name}" disables JWT verification (verify_jwt = false); confirm explicit webhook signature or custom auth checks.`
          );
        }
      } else if (e.key === 'entrypoint') {
        fn.entrypoint = e.parsed.display;
      } else if (e.key === 'enabled') {
        fn.enabled = e.parsed.value !== false;
      }
    }

    // Auth OAuth providers: [auth.external.<provider>]
    const oauthMatch = e.section.match(/^auth\.external\.(.+)$/);
    if (oauthMatch) {
      const prov = unquote(oauthMatch[1]);
      if (!oauthMap.has(prov)) {
        oauthMap.set(prov, { provider: prov, line: e.line, enabled: false, clientId: '(not set)', secretRef: '(not set)' });
      }
      const o = oauthMap.get(prov);
      if (e.key === 'enabled') o.enabled = e.parsed.value === true;
      if (e.key === 'client_id') o.clientId = e.parsed.display;
      if (e.key === 'secret') o.secretRef = e.parsed.display;
    }

    // Auth findings
    if (e.section === 'auth' && e.key === 'enable_anonymous_sign_ins' && e.parsed.value === true) {
      addFinding(
        'warning',
        'auth',
        'anonymous-sign-ins-enabled',
        e.line,
        'auth.enable_anonymous_sign_ins',
        'Anonymous sign-ins are enabled (enable_anonymous_sign_ins = true); ensure RLS policies distinguish is_anonymous JWT claims.'
      );
    }
    if (e.section === 'auth.email' && e.key === 'enable_confirmations' && e.parsed.value === false) {
      addFinding(
        'error',
        'auth',
        'email-confirmations-disabled',
        e.line,
        'auth.email.enable_confirmations',
        'Email confirmations are disabled (enable_confirmations = false); unverified accounts can sign in immediately.'
      );
    }
    if (e.section === 'auth' && e.key === 'minimum_password_length' && typeof e.parsed.value === 'number' && e.parsed.value < 8) {
      addFinding(
        'warning',
        'auth',
        'weak-password-length',
        e.line,
        'auth.minimum_password_length',
        `minimum_password_length is ${e.parsed.value} (below recommended minimum of 8 characters).`
      );
    }
    if (e.section === 'auth' && e.key === 'site_url' && typeof e.parsed.value === 'string') {
      if (/^http:\/\//i.test(e.parsed.value) && !/^http:\/\/(localhost|127\.0\.0\.1|0\.0\.0\.0)(:|\/|$)/i.test(e.parsed.value)) {
        addFinding(
          'warning',
          'auth',
          'insecure-site-url',
          e.line,
          'auth.site_url',
          `site_url uses plaintext HTTP for a non-localhost origin (${e.parsed.value}); use HTTPS for production redirects.`
        );
      }
    }

    // Plaintext secret check
    if (SECRET_KEY_RE.test(e.key) && e.parsed.type === 'string' && !isEnvReference(e.parsed.value)) {
      addFinding(
        'error',
        'secrets',
        'plaintext-secret-value',
        e.line,
        fullKey,
        `Secret "${fullKey}" has a hardcoded literal value instead of an env(...) reference.`
      );
    }
  }

  const buckets = Array.from(bucketsMap.values());
  const functions = Array.from(functionsMap.values());
  const oauthProviders = Array.from(oauthMap.values());

  // Build searchable rows
  const rows = entries.map((e, idx) => {
    const fullName = e.section === 'root' ? e.key : `${e.section}.${e.key}`;
    const rowFindings = findings.filter((f) => f.line === e.line);
    const errCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warnCount = rowFindings.filter((f) => f.severity === 'warning').length;
    const kind = sectionCategory(e.section);
    const risk = errCount > 0
      ? `${errCount} error${errCount > 1 ? 's' : ''}`
      : (warnCount > 0 ? `${warnCount} warning${warnCount > 1 ? 's' : ''}` : 'ok');
    const isSecret = SECRET_KEY_RE.test(e.key) && !isEnvReference(e.parsed.value);
    const displayVal = isSecret ? `${e.parsed.display.slice(0, 4)}*** (literal)` : e.parsed.display;
    return {
      index: idx + 1,
      line: e.line,
      name: fullName,
      kind,
      section: e.section,
      signature: displayVal,
      badge: e.section === 'root' ? 'root' : e.section.split('.')[0],
      risk,
      errorCount: errCount,
      warningCount: warnCount,
      raw: isSecret ? `${e.key} = "<redacted literal secret>"` : e.raw,
      findings: rowFindings,
      attrs: [
        { key: 'Section', value: `[${e.section}]` },
        { key: 'Key', value: e.key },
        { key: 'Type', value: e.parsed.type },
        { key: 'Value', value: displayVal },
        { key: 'Line', value: String(e.line) },
      ],
    };
  });

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    fileName,
    totalLines: lines.length,
    meta,
    ports,
    schemas,
    buckets,
    functions,
    oauthProviders,
    findings,
    rows,
    stats: {
      rowCount: rows.length,
      portCount: ports.length,
      schemaCount: schemas.length,
      bucketCount: buckets.length,
      functionCount: functions.length,
      oauthCount: oauthProviders.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# Supabase Auth, RLS, Edge Function and Storage Security Audit',
    '',
    `Generated offline by Supabase Config & RLS Auditor (zero CLI or cloud calls).`,
    '',
    '## Summary',
    '',
    '| File | Project ID | Postgres | Ports | Buckets | Edge Functions | Errors | Warnings |',
    '| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const item of entries) {
    const p = item.parsed;
    lines.push(`| ${item.fileName} | ${p.meta.projectId} | ${p.meta.pgVersion} | ${p.stats.portCount} | ${p.stats.bucketCount} | ${p.stats.functionCount} | ${p.stats.findingErrors} | ${p.stats.findingWarnings} |`);
  }
  lines.push('');

  for (const item of entries) {
    const p = item.parsed;
    lines.push(`## ${item.fileName}`);
    lines.push('');
    if (!p.findings.length) {
      lines.push('No static security findings detected.');
      lines.push('');
      continue;
    }
    lines.push('| Severity | Category | Rule | Line | Target | Finding |');
    lines.push('| --- | --- | --- | ---: | --- | --- |');
    for (const f of p.findings) {
      lines.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = [
    `# Supabase Config Diff: ${leftName} vs ${rightName}`,
    '',
    '## Metadata Comparison',
    '',
    `| Field | ${leftName} | ${rightName} |`,
    '| --- | --- | --- |',
    `| Project ID | ${left.meta.projectId} | ${right.meta.projectId} |`,
    `| Postgres | ${left.meta.pgVersion} | ${right.meta.pgVersion} |`,
    `| Site URL | ${left.meta.siteUrl} | ${right.meta.siteUrl} |`,
    `| Errors / Warnings | ${left.stats.findingErrors} / ${left.stats.findingWarnings} | ${right.stats.findingErrors} / ${right.stats.findingWarnings} |`,
    '',
  ];

  const leftMap = new Map(left.rows.map((r) => [r.name, r.signature]));
  const rightMap = new Map(right.rows.map((r) => [r.name, r.signature]));
  const allKeys = Array.from(new Set([...leftMap.keys(), ...rightMap.keys()])).sort();
  const changed = [];
  for (const k of allKeys) {
    const lv = leftMap.has(k) ? leftMap.get(k) : '(missing)';
    const rv = rightMap.has(k) ? rightMap.get(k) : '(missing)';
    if (lv !== rv) changed.push({ key: k, left: lv, right: rv });
  }

  lines.push('## Setting Changes');
  lines.push('');
  if (!changed.length) {
    lines.push('No differences found across parsed keys.');
  } else {
    lines.push(`| Key | ${leftName} | ${rightName} |`);
    lines.push('| --- | --- | --- |');
    for (const c of changed) {
      lines.push(`| \`${c.key}\` | \`${c.left}\` | \`${c.right}\` |`);
    }
  }
  lines.push('');

  lines.push('## Edge Function & Bucket Changes');
  lines.push('');
  const lFns = new Map(left.functions.map((f) => [f.name, f.verifyJwt ? 'verify_jwt=true' : 'verify_jwt=false']));
  const rFns = new Map(right.functions.map((f) => [f.name, f.verifyJwt ? 'verify_jwt=true' : 'verify_jwt=false']));
  const fnNames = Array.from(new Set([...lFns.keys(), ...rFns.keys()])).sort();
  if (fnNames.length) {
    lines.push(`| Edge Function | ${leftName} | ${rightName} |`);
    lines.push('| --- | --- | --- |');
    for (const n of fnNames) {
      lines.push(`| \`${n}\` | ${lFns.get(n) || '(none)'} | ${rFns.get(n) || '(none)'} |`);
    }
  } else {
    lines.push('No Edge Functions configured in either file.');
  }
  lines.push('');
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  if (/[",\n\r]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function buildProjectSpecCsv(parsed) {
  const lines = ['Category,Section,Name,Value,Line'];
  for (const p of parsed.ports) {
    lines.push(['port', p.service, p.key, p.port, p.line].map(csvCell).join(','));
  }
  for (const sc of parsed.schemas) {
    lines.push(['schema', 'api', sc.kind, sc.schema, sc.line].map(csvCell).join(','));
  }
  for (const b of parsed.buckets) {
    lines.push(['bucket', 'storage', b.name, `public=${b.isPublic}; limit=${b.fileSizeLimit}`, b.line].map(csvCell).join(','));
  }
  for (const fn of parsed.functions) {
    lines.push(['function', 'functions', fn.name, `verify_jwt=${fn.verifyJwt}; entrypoint=${fn.entrypoint}`, fn.line].map(csvCell).join(','));
  }
  for (const o of parsed.oauthProviders) {
    lines.push(['oauth', 'auth.external', o.provider, `enabled=${o.enabled}`, o.line].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

function buildProjectSpecMarkdown(parsed, fileName) {
  const lines = [
    `# Supabase Service, Port and Function Inventory: ${fileName}`,
    '',
    `- Project ID: \`${parsed.meta.projectId}\``,
    `- Postgres Version: \`${parsed.meta.pgVersion}\``,
    `- Site URL: \`${parsed.meta.siteUrl}\``,
    '',
    '## Ports',
    '',
    '| Service | Key | Port | Line |',
    '| --- | --- | ---: | ---: |',
  ];
  for (const p of parsed.ports) {
    lines.push(`| \`${p.service}\` | \`${p.key}\` | ${p.port} | ${p.line} |`);
  }
  if (!parsed.ports.length) lines.push('| (none) | - | - | - |');
  lines.push('', '## Exposed Schemas', '', '| Kind | Schema | Line |', '| --- | --- | ---: |');
  for (const sc of parsed.schemas) {
    lines.push(`| \`${sc.kind}\` | \`${sc.schema}\` | ${sc.line} |`);
  }
  if (!parsed.schemas.length) lines.push('| (none) | - | - |');
  lines.push('', '## Storage Buckets', '', '| Bucket | Public | Size Limit | Line |', '| --- | --- | --- | ---: |');
  for (const b of parsed.buckets) {
    lines.push(`| \`${b.name}\` | ${b.isPublic ? 'yes' : 'no'} | ${b.fileSizeLimit} | ${b.line} |`);
  }
  if (!parsed.buckets.length) lines.push('| (none) | - | - | - |');
  lines.push('', '## Edge Functions', '', '| Function | Verify JWT | Entrypoint | Line |', '| --- | --- | --- | ---: |');
  for (const fn of parsed.functions) {
    lines.push(`| \`${fn.name}\` | ${fn.verifyJwt ? 'true' : 'false'} | \`${fn.entrypoint}\` | ${fn.line} |`);
  }
  if (!parsed.functions.length) lines.push('| (none) | - | - | - |');
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  parseSupabaseConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildProjectSpecCsv,
  buildProjectSpecMarkdown,
};
