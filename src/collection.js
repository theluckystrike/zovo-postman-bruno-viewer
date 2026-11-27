'use strict';
// Offline parser for Postman collections/environments, Bruno .bru/bruno.json, and Insomnia exports.
// Pure JavaScript, zero dependencies, zero network calls, zero subprocesses.

const SECRET_KEY_RE = /(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|auth[_-]?token|bearer|token|x-api-key|authorization)/i;
const SECRET_VALUE_RE = /\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._-]{16,}|Basic\s+[A-Za-z0-9+/=]{12,})\b/;
const TEMPLATE_RE = /(\{\{[^}]+\}\}|\$\{[^}]+\}|<[^>]+>|YOUR_|REPLACE_ME|CHANGE_ME|EXAMPLE|DUMMY|REDACTED|\*{3,})/i;
const QUERY_SECRET_RE = /[?&](api[_-]?key|token|access[_-]?token|secret|password|auth)=([^&#]+)/i;
const HTTP_URL_RE = /^http:\/\/(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1\]|example\.com\b)/i;
const MUTATING_RE = /^(POST|PUT|PATCH|DELETE)$/i;
const UNSAFE_SCRIPT_RE = /(rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|\beval\s*\(|new\s+Function\s*\()/i;

function detectFormat(fileName, text) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.bru')) return 'Bruno Request (.bru)';
  if (lower === 'bruno.json') return 'Bruno Manifest (bruno.json)';
  if (lower.endsWith('.postman_environment.json')) return 'Postman Environment';
  if (lower.endsWith('.postman_collection.json')) return 'Postman Collection';
  if (/^insomnia.*\.json$/.test(lower)) return 'Insomnia Export';
  if (/"_postman_variable_scope"\s*:\s*"environment"/i.test(text)) return 'Postman Environment';
  if (/"schema"\s*:\s*"https:\/\/schema\.getpostman\.com/i.test(text)) return 'Postman Collection';
  if (/"_type"\s*:\s*"export"/i.test(text)) return 'Insomnia Export';
  return 'API Collection';
}

function isHardcodedSecret(key, val) {
  const s = String(val == null ? '' : val).trim();
  if (!s || TEMPLATE_RE.test(s)) return false;
  if (SECRET_VALUE_RE.test(s)) return true;
  if (SECRET_KEY_RE.test(String(key || '')) && s.length >= 8 && !/^(true|false|null|none|bearer|basic|apikey)$/i.test(s)) {
    return true;
  }
  return false;
}

function redactIfSecret(key, val) {
  return isHardcodedSecret(key, val) ? '[REDACTED SECRET]' : String(val == null ? '' : val);
}

function extractPostmanUrl(urlObj) {
  if (!urlObj) return '';
  if (typeof urlObj === 'string') return urlObj;
  if (typeof urlObj.raw === 'string') return urlObj.raw;
  const proto = urlObj.protocol ? `${urlObj.protocol}://` : '';
  const host = Array.isArray(urlObj.host) ? urlObj.host.join('.') : (urlObj.host || '');
  const p = Array.isArray(urlObj.path) ? `/${urlObj.path.join('/')}` : (urlObj.path || '');
  return `${proto}${host}${p}`;
}

function extractPostmanAuth(authObj, inheritedType = 'none') {
  if (!authObj || !authObj.type) return { type: inheritedType, rawSecret: '', label: inheritedType };
  const t = String(authObj.type).toLowerCase();
  let rawSecret = '';
  const entries = Array.isArray(authObj[t]) ? authObj[t] : [];
  for (const kv of entries) {
    if (kv && typeof kv.value === 'string' && /(token|password|key|secret|value)/i.test(String(kv.key || ''))) {
      rawSecret = kv.value;
    }
  }
  return { type: t, rawSecret, label: t };
}

function parseBru(text, fileName) {
  const lines = text.split(/\r?\n/);
  const blocks = {};
  let current = null;
  let currentLine = 1;
  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    const openMatch = trimmed.match(/^([a-zA-Z0-9_:-]+)\s*\{\s*$/);
    if (openMatch && !current) {
      current = openMatch[1];
      currentLine = i + 1;
      blocks[current] = { line: currentLine, lines: [] };
      continue;
    }
    if (trimmed === '}' && current) {
      current = null;
      continue;
    }
    if (current) {
      blocks[current].lines.push({ line: i + 1, text: raw });
    }
  }

  const kvOf = (blockName) => {
    const out = {};
    const b = blocks[blockName];
    if (!b) return out;
    for (const item of b.lines) {
      const m = item.text.trim().match(/^([^:]+):\s*(.*)$/);
      if (m) out[m[1].trim()] = { value: m[2].trim(), line: item.line };
    }
    return out;
  };

  const meta = kvOf('meta');
  const methods = ['get', 'post', 'put', 'patch', 'delete', 'head', 'options'];
  let method = 'GET';
  let url = '';
  let reqLine = 1;
  let authMode = 'none';

  for (const m of methods) {
    if (blocks[m]) {
      method = m.toUpperCase();
      reqLine = blocks[m].line;
      const kv = kvOf(m);
      url = kv.url ? kv.url.value : '';
      if (kv.auth) authMode = kv.auth.value.toLowerCase();
      break;
    }
  }

  const headersKv = kvOf('headers');
  const headers = Object.entries(headersKv).map(([k, v]) => ({ key: k, value: v.value, line: v.line }));
  const varsKv = { ...kvOf('vars:pre-request'), ...kvOf('vars:post-response') };
  const variables = Object.entries(varsKv).map(([k, v]) => ({ key: k, value: v.value, line: v.line, scope: 'bru-var' }));

  let authSecret = '';
  for (const bk of Object.keys(blocks)) {
    if (bk.startsWith('auth:')) {
      authMode = bk.slice(5);
      const akv = kvOf(bk);
      for (const [k, v] of Object.entries(akv)) {
        if (/(token|password|key|secret|value)/i.test(k)) authSecret = v.value;
      }
    }
  }

  const scripts = [];
  for (const bk of ['script:pre-request', 'script:post-response', 'tests']) {
    if (blocks[bk]) {
      scripts.push({
        name: bk,
        line: blocks[bk].line,
        code: blocks[bk].lines.map((l) => l.text).join('\n'),
      });
    }
  }

  return {
    title: (meta.name && meta.name.value) || fileName,
    endpoints: [
      {
        line: reqLine,
        name: (meta.name && meta.name.value) || fileName,
        folder: 'root',
        method,
        url,
        auth: { type: authMode, rawSecret: authSecret, label: authMode },
        headers,
        bodyMode: blocks['body:json'] ? 'json' : (blocks['body:text'] ? 'text' : 'none'),
        scripts,
      },
    ],
    variables,
  };
}

function parseCollection(input, fileName = 'collection.postman_collection.json') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName, text);

  const rows = [];
  const findings = [];
  const authItems = [];
  const varItems = [];
  const hygieneItems = [];
  const endpoints = [];
  let collectionTitle = fileName;

  function pushFinding(f) {
    findings.push(f);
    hygieneItems.push({
      line: f.line,
      target: f.target,
      check: f.rule,
      status: f.severity,
      detail: f.message,
    });
  }

  function findLineFor(needle, fallback = 1) {
    if (!needle) return fallback;
    const idx = lines.findIndex((l) => l.includes(needle));
    return idx >= 0 ? idx + 1 : fallback;
  }

  function analyzeEndpoint(ep) {
    const rowFindings = [];
    const addF = (severity, category, rule, message) => {
      const f = { severity, category, rule, line: ep.line, target: `${ep.method} ${ep.name}`, message };
      rowFindings.push(f);
      pushFinding(f);
    };

    const url = String(ep.url || '');
    const authType = (ep.auth && ep.auth.type) || 'none';

    if (ep.auth && ep.auth.rawSecret && isHardcodedSecret(authType, ep.auth.rawSecret)) {
      const rule = authType === 'basic' ? 'api-hardcoded-basic-auth' : 'api-hardcoded-secret';
      addF('error', 'Secrets', rule, `Hardcoded ${authType} credential detected in "${ep.name}". Use a {{variable}} placeholder.`);
    }

    for (const h of ep.headers || []) {
      if (isHardcodedSecret(h.key, h.value)) {
        addF('error', 'Secrets', 'api-hardcoded-secret', `Header "${h.key}" in "${ep.name}" contains a hardcoded secret or token.`);
      }
    }

    const qm = url.match(QUERY_SECRET_RE);
    if (qm && !TEMPLATE_RE.test(qm[2])) {
      addF('error', 'Secrets', 'api-secret-in-query', `Sensitive parameter "${qm[1]}" is passed directly in the URL query string.`);
    }

    if (HTTP_URL_RE.test(url)) {
      addF('warning', 'Network', 'api-insecure-http', `Non-localhost insecure http:// endpoint "${url}".`);
    }

    if (MUTATING_RE.test(ep.method) && (authType === 'none' || authType === 'noauth')) {
      addF('warning', 'Auth', 'api-unauth-mutation', `Mutating ${ep.method} endpoint "${ep.name}" has no authentication configured.`);
    }

    for (const sc of ep.scripts || []) {
      if (UNSAFE_SCRIPT_RE.test(sc.code || '')) {
        addF('warning', 'Scripts', 'api-unsafe-script', `Script "${sc.name}" disables TLS verification or invokes dynamic eval().`);
      }
      if (SECRET_VALUE_RE.test(sc.code || '') && !TEMPLATE_RE.test(sc.code || '')) {
        addF('error', 'Secrets', 'api-hardcoded-secret', `Script "${sc.name}" contains a hardcoded credential or token.`);
      }
    }

    const errCount = rowFindings.filter((f) => f.severity === 'error').length;
    const warnCount = rowFindings.filter((f) => f.severity === 'warning').length;
    const risk = errCount > 0 ? `${errCount} error(s)` : (warnCount > 0 ? `${warnCount} warning(s)` : 'ok');

    endpoints.push(ep);
    authItems.push({
      line: ep.line,
      method: ep.method,
      name: ep.name,
      folder: ep.folder,
      auth: authType,
      url,
      status: errCount > 0 ? 'error' : (warnCount > 0 ? 'warning' : 'ok'),
    });

    rows.push({
      index: rows.length,
      line: ep.line,
      name: ep.name,
      scope: ep.folder || 'root',
      kind: 'endpoint',
      value: url || '(no url)',
      security: `${ep.method} · auth:${authType}`,
      badge: ep.method,
      risk,
      errorCount: errCount,
      warningCount: warnCount,
      raw: `${ep.method} ${url}\nFolder: ${ep.folder || 'root'}\nAuth: ${authType}\nHeaders: ${(ep.headers || []).length}`,
      findings: rowFindings,
      attrs: [
        { key: 'Method', value: ep.method },
        { key: 'URL', value: url || '(none)' },
        { key: 'Folder', value: ep.folder || 'root' },
        { key: 'Auth Mode', value: authType },
        { key: 'Body Mode', value: ep.bodyMode || 'none' },
        { key: 'Headers', value: String((ep.headers || []).length) },
        { key: 'Scripts', value: String((ep.scripts || []).length) },
      ],
    });
  }

  function analyzeVariable(v) {
    const rowFindings = [];
    const exposed = isHardcodedSecret(v.key, v.value);
    if (exposed) {
      const f = {
        severity: 'error',
        category: 'Secrets',
        rule: 'api-env-secret-exposed',
        line: v.line,
        target: v.key,
        message: `Variable "${v.key}" contains a hardcoded secret value in ${v.scope}.`,
      };
      rowFindings.push(f);
      pushFinding(f);
    }
    const safeVal = redactIfSecret(v.key, v.value);
    varItems.push({
      line: v.line,
      key: v.key,
      scope: v.scope,
      value: safeVal,
      status: exposed ? 'exposed' : 'ok',
    });
    rows.push({
      index: rows.length,
      line: v.line,
      name: v.key,
      scope: v.scope,
      kind: 'variable',
      value: safeVal.slice(0, 120),
      security: exposed ? 'secret-exposed' : 'variable',
      badge: 'var',
      risk: exposed ? '1 error(s)' : 'ok',
      errorCount: exposed ? 1 : 0,
      warningCount: 0,
      raw: `${v.key} = ${safeVal}`,
      findings: rowFindings,
      attrs: [
        { key: 'Variable', value: v.key },
        { key: 'Scope', value: v.scope },
        { key: 'Value', value: safeVal },
      ],
    });
  }

  if (format === 'Bruno Request (.bru)') {
    const parsedBru = parseBru(text, fileName);
    collectionTitle = parsedBru.title;
    for (const ep of parsedBru.endpoints) analyzeEndpoint(ep);
    for (const v of parsedBru.variables) analyzeVariable(v);
  } else {
    let data;
    try {
      data = JSON.parse(text);
    } catch (e) {
      throw new Error(`Invalid JSON in ${fileName}: ${e.message}`);
    }

    if (format === 'Bruno Manifest (bruno.json)') {
      collectionTitle = data.name || fileName;
      rows.push({
        index: rows.length,
        line: 1,
        name: collectionTitle,
        scope: 'bruno.json',
        kind: 'manifest',
        value: `v${data.version || '1'} · ${data.type || 'collection'}`,
        security: 'manifest',
        badge: 'bruno',
        risk: 'ok',
        errorCount: 0,
        warningCount: 0,
        raw: JSON.stringify(data, null, 2).slice(0, 1000),
        findings: [],
        attrs: [
          { key: 'Collection Name', value: collectionTitle },
          { key: 'Version', value: String(data.version || '1') },
          { key: 'Type', value: String(data.type || 'collection') },
          { key: 'Ignore Patterns', value: Array.isArray(data.ignore) ? data.ignore.join(', ') : '(none)' },
        ],
      });
    } else if (format === 'Postman Environment' || Array.isArray(data.values)) {
      collectionTitle = data.name || fileName;
      for (const v of data.values || []) {
        if (!v || !v.key) continue;
        analyzeVariable({
          line: findLineFor(`"${v.key}"`, 1),
          key: v.key,
          value: v.value || '',
          scope: v.type === 'secret' ? 'env-secret' : 'env',
        });
      }
    } else if (format === 'Insomnia Export' || Array.isArray(data.resources)) {
      const resources = Array.isArray(data.resources) ? data.resources : [];
      const ws = resources.find((r) => r._type === 'workspace');
      collectionTitle = (ws && ws.name) || fileName;
      for (const r of resources) {
        if (r._type === 'request') {
          const auth = r.authentication && r.authentication.type
            ? { type: r.authentication.type, rawSecret: r.authentication.token || r.authentication.password || '', label: r.authentication.type }
            : { type: 'none', rawSecret: '', label: 'none' };
          analyzeEndpoint({
            line: findLineFor(`"${r.name}"`, 1),
            name: r.name || 'Unnamed Request',
            folder: 'insomnia',
            method: (r.method || 'GET').toUpperCase(),
            url: r.url || '',
            auth,
            headers: (r.headers || []).map((h) => ({ key: h.name || '', value: h.value || '' })),
            bodyMode: (r.body && r.body.mimeType) || 'none',
            scripts: [],
          });
        } else if (r._type === 'environment' && r.data && typeof r.data === 'object') {
          for (const [k, v] of Object.entries(r.data)) {
            analyzeVariable({ line: findLineFor(`"${k}"`, 1), key: k, value: String(v), scope: r.name || 'insomnia-env' });
          }
        }
      }
    } else {
      // Postman Collection v2.0 / v2.1
      collectionTitle = (data.info && data.info.name) || fileName;
      const rootAuth = extractPostmanAuth(data.auth, 'none');

      for (const v of data.variable || []) {
        if (!v || !v.key) continue;
        analyzeVariable({
          line: findLineFor(`"${v.key}"`, 1),
          key: v.key,
          value: v.value || '',
          scope: 'collection-var',
        });
      }

      const walkItems = (items, folderPath, inheritedAuth) => {
        for (const item of items || []) {
          if (!item) continue;
          const folderAuth = item.auth ? extractPostmanAuth(item.auth, inheritedAuth.type) : inheritedAuth;
          if (Array.isArray(item.item)) {
            const nextFolder = folderPath ? `${folderPath}/${item.name || 'folder'}` : (item.name || 'folder');
            walkItems(item.item, nextFolder, folderAuth);
          } else if (item.request) {
            const req = typeof item.request === 'string' ? { method: 'GET', url: item.request } : item.request;
            const auth = req.auth ? extractPostmanAuth(req.auth, folderAuth.type) : folderAuth;
            const scripts = (item.event || []).map((ev) => ({
              name: ev.listen || 'script',
              code: ev.script && Array.isArray(ev.script.exec) ? ev.script.exec.join('\n') : '',
            }));
            analyzeEndpoint({
              line: findLineFor(`"${item.name}"`, 1),
              name: item.name || 'Unnamed Request',
              folder: folderPath || 'root',
              method: String(req.method || 'GET').toUpperCase(),
              url: extractPostmanUrl(req.url),
              auth,
              headers: (req.header || []).map((h) => ({ key: h.key || '', value: h.value || '' })),
              bodyMode: (req.body && req.body.mode) || 'none',
              scripts,
            });
          }
        }
      };

      walkItems(data.item || [], '', rootAuth);
    }
  }

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;
  const protectedCount = authItems.filter((a) => a.auth && a.auth !== 'none' && a.auth !== 'noauth').length;

  return {
    meta: {
      fileName,
      format,
      title: collectionTitle,
    },
    totalLines: lines.length,
    rows,
    endpoints,
    authItems,
    varItems,
    hygieneItems,
    findings,
    stats: {
      rowCount: rows.length,
      endpointCount: endpoints.length,
      protectedCount,
      varCount: varItems.length,
      hygieneCount: hygieneItems.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = [
    '# API Collection Security & Auth Audit',
    '',
    `Audited ${entries.length} collection file(s) offline.`,
    '',
    '| File | Format | Endpoints | Protected | Variables | Errors | Warnings |',
    '| --- | --- | ---: | ---: | ---: | ---: | ---: |',
  ];
  for (const e of entries) {
    const s = e.parsed.stats;
    lines.push(`| \`${e.fileName}\` | ${e.parsed.meta.format} | ${s.endpointCount} | ${s.protectedCount} | ${s.varCount} | ${s.findingErrors} | ${s.findingWarnings} |`);
  }
  lines.push('', '## Findings', '');
  let totalF = 0;
  for (const e of entries) {
    if (!e.parsed.findings.length) continue;
    lines.push(`### ${e.fileName}`, '');
    for (const f of e.parsed.findings) {
      totalF += 1;
      lines.push(`- **${f.severity.toUpperCase()}** \`${f.rule}\` (line ${f.line}, \`${f.target}\`): ${f.message}`);
    }
    lines.push('');
  }
  if (!totalF) lines.push('No security findings detected.', '');
  return lines.join('\n');
}

function buildDiffMarkdown(leftName, leftParsed, rightName, rightParsed) {
  const keyOf = (ep) => `${ep.method} ${ep.url || ep.name}`;
  const leftMap = new Map(leftParsed.endpoints.map((e) => [keyOf(e), e]));
  const rightMap = new Map(rightParsed.endpoints.map((e) => [keyOf(e), e]));
  const added = [];
  const removed = [];
  const authChanged = [];

  for (const [k, ep] of rightMap.entries()) {
    if (!leftMap.has(k)) added.push(ep);
    else if ((leftMap.get(k).auth && leftMap.get(k).auth.type) !== (ep.auth && ep.auth.type)) {
      authChanged.push({ key: k, left: leftMap.get(k).auth.type, right: ep.auth.type });
    }
  }
  for (const [k, ep] of leftMap.entries()) {
    if (!rightMap.has(k)) removed.push(ep);
  }

  const lines = [
    `# API Collection Diff: ${leftName} vs ${rightName}`,
    '',
    `| Metric | ${leftName} | ${rightName} |`,
    '| --- | ---: | ---: |',
    `| Endpoints | ${leftParsed.stats.endpointCount} | ${rightParsed.stats.endpointCount} |`,
    `| Protected Endpoints | ${leftParsed.stats.protectedCount} | ${rightParsed.stats.protectedCount} |`,
    `| Variables | ${leftParsed.stats.varCount} | ${rightParsed.stats.varCount} |`,
    `| Errors | ${leftParsed.stats.findingErrors} | ${rightParsed.stats.findingErrors} |`,
    `| Warnings | ${leftParsed.stats.findingWarnings} | ${rightParsed.stats.findingWarnings} |`,
    '',
    `## Added Endpoints (${added.length})`,
    '',
    ...(added.length ? added.map((e) => `- \`${e.method}\` \`${e.url}\` (${e.name})`) : ['- None']),
    '',
    `## Removed Endpoints (${removed.length})`,
    '',
    ...(removed.length ? removed.map((e) => `- \`${e.method}\` \`${e.url}\` (${e.name})`) : ['- None']),
    '',
    `## Auth Changes (${authChanged.length})`,
    '',
    ...(authChanged.length ? authChanged.map((c) => `- \`${c.key}\`: \`${c.left}\` -> \`${c.right}\``) : ['- None']),
    '',
  ];
  return lines.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const lines = ['line,kind,name,folder,method_or_scope,url_or_value,risk'];
  for (const r of parsed.rows) {
    lines.push([r.line, r.kind, r.name, r.scope, r.security, r.value, r.risk].map(csvCell).join(','));
  }
  return lines.join('\n') + '\n';
}

function buildCurlSnippets(parsed) {
  const out = [];
  for (const ep of parsed.endpoints) {
    const parts = [`curl -X ${ep.method} '${ep.url.replace(/'/g, "'\\''")}'`];
    for (const h of ep.headers || []) {
      const safeVal = redactIfSecret(h.key, h.value).replace(/'/g, "'\\''");
      parts.push(`  -H '${h.key}: ${safeVal}'`);
    }
    out.push(`# ${ep.name}\n${parts.join(' \\\n')}\n`);
  }
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const s = parsed.stats;
  const lines = [
    `# API Collection Inventory: ${fileName}`,
    '',
    `- Format: ${parsed.meta.format}`,
    `- Endpoints: ${s.endpointCount} (${s.protectedCount} with auth)`,
    `- Variables: ${s.varCount}`,
    `- Findings: ${s.findingErrors} error(s), ${s.findingWarnings} warning(s)`,
    '',
    '| Line | Kind | Name | Folder | Posture | Value / URL | Status |',
    '| ---: | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    lines.push(`| ${r.line} | ${r.kind} | \`${r.name}\` | \`${r.scope}\` | \`${r.security}\` | \`${r.value.replace(/\|/g, '\\|')}\` | ${r.risk} |`);
  }
  const curls = buildCurlSnippets(parsed);
  if (curls) {
    lines.push('', '## Redacted cURL Snippets', '', '```bash', curls.trim(), '```', '');
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  detectFormat,
  parseCollection,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildInventoryMarkdown,
  buildCurlSnippets,
};
