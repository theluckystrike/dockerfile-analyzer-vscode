'use strict';
// Pure JavaScript Dockerfile / Containerfile parser, multi-stage graph, layer cache analyzer & security checks.
// Zero Docker daemon or network calls.

const LAYER_OPS = new Set(['RUN', 'COPY', 'ADD']);
const SECRET_KEY_RE = /(?:^|_)(PASS(?:WORD|WD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|CLIENT_?SECRET|DB_?PASS|AWS_SECRET|GITHUB_TOKEN|STRIPE_KEY)(?:$|_)/i;
const DEP_INSTALL_RE = /\b(npm\s+(ci|install)|yarn\s+install|pnpm\s+install|pip3?\s+install|poetry\s+install|go\s+mod\s+download|bundle\s+install|composer\s+install|cargo\s+(build|fetch))\b/i;
const PIPE_TO_SHELL_RE = /\b(curl|wget)\b[^|\n]*\|\s*(sh|bash|ash|zsh|dash)\b/i;

function parseBaseImage(ref) {
  const clean = String(ref || '').trim();
  const digestIdx = clean.indexOf('@');
  const digest = digestIdx >= 0 ? clean.slice(digestIdx + 1) : '';
  const withoutDigest = digestIdx >= 0 ? clean.slice(0, digestIdx) : clean;
  const lastSlash = withoutDigest.lastIndexOf('/');
  const colonIdx = withoutDigest.indexOf(':', lastSlash + 1);
  const repo = colonIdx >= 0 ? withoutDigest.slice(0, colonIdx) : withoutDigest;
  const tag = colonIdx >= 0 ? withoutDigest.slice(colonIdx + 1) : '';
  return { raw: clean, repo, tag, digest, isScratch: repo.toLowerCase() === 'scratch' };
}

function parseLogicalInstructions(text) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  let escapeChar = '\\';
  const directives = {};
  const instructions = [];

  let i = 0;
  // Parse leading parser directives (# syntax=..., # escape=...)
  while (i < lines.length) {
    const trimmed = lines[i].trim();
    if (!trimmed) { i += 1; continue; }
    const dm = trimmed.match(/^#\s*([a-zA-Z]+)\s*=\s*(.+)$/);
    if (dm && instructions.length === 0) {
      const k = dm[1].toLowerCase();
      const v = dm[2].trim();
      directives[k] = v;
      if (k === 'escape' && (v === '`' || v === '\\')) escapeChar = v;
      i += 1;
      continue;
    }
    break;
  }

  let acc = '';
  let startLine = 0;
  for (; i < lines.length; i += 1) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!acc) {
      if (!trimmed || trimmed.startsWith('#')) continue;
      startLine = i + 1;
    } else if (trimmed.startsWith('#')) {
      continue;
    }
    const endsWithEscape = rawLine.trimEnd().endsWith(escapeChar);
    const piece = endsWithEscape ? rawLine.trimEnd().slice(0, -1) : rawLine;
    acc = acc ? `${acc} ${piece.trim()}` : piece.trim();
    if (!endsWithEscape) {
      const m = acc.match(/^([A-Za-z]+)(?:\s+([\s\S]*))?$/);
      if (m) {
        instructions.push({
          line: startLine,
          endLine: i + 1,
          op: m[1].toUpperCase(),
          args: (m[2] || '').trim(),
          raw: acc,
        });
      }
      acc = '';
    }
  }
  if (acc) {
    const m = acc.match(/^([A-Za-z]+)(?:\s+([\s\S]*))?$/);
    if (m) {
      instructions.push({
        line: startLine,
        endLine: lines.length,
        op: m[1].toUpperCase(),
        args: (m[2] || '').trim(),
        raw: acc,
      });
    }
  }
  return { directives, escapeChar, instructions, totalLines: lines.length };
}

function parseDockerfile(input, fileName = 'Dockerfile') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const { directives, instructions, totalLines } = parseLogicalInstructions(text);
  if (!instructions.length) {
    throw new Error(`"${fileName}" does not contain any Dockerfile instructions.`);
  }

  const stages = [];
  const edges = [];
  const findings = [];
  const rows = [];
  let currentStage = null;
  let stageCounter = 0;
  let globalArgs = {};

  function addFinding(severity, category, rule, line, stageName, message) {
    const f = { severity, category, rule, line, stage: stageName || '(global)', message };
    findings.push(f);
    return f;
  }

  for (let idx = 0; idx < instructions.length; idx += 1) {
    const ins = instructions[idx];
    const rowFindings = [];
    const isLayer = LAYER_OPS.has(ins.op);

    if (ins.op === 'FROM') {
      const tokens = ins.args.split(/\s+/).filter(Boolean);
      let platform = '';
      const rest = [];
      for (const tok of tokens) {
        if (tok.startsWith('--platform=')) platform = tok.slice('--platform='.length);
        else rest.push(tok);
      }
      const baseRef = rest[0] || '';
      let alias = '';
      if (rest.length >= 3 && rest[1].toUpperCase() === 'AS') alias = rest[2];
      const base = parseBaseImage(baseRef);
      const stageName = alias || `stage-${stageCounter}`;
      currentStage = {
        index: stageCounter,
        name: stageName,
        alias: alias || null,
        baseImage: base.raw,
        repo: base.repo,
        tag: base.tag,
        digest: base.digest,
        platform,
        isScratch: base.isScratch,
        line: ins.line,
        instructionCount: 1,
        layerCount: 0,
        lastUser: '',
        hasHealthcheck: false,
        exposedPorts: [],
        copiedAllAtLine: null,
        depInstallAtLine: null,
        consecutiveRuns: 0,
        referencedBy: [],
        dependsOnStages: [],
      };
      stages.push(currentStage);
      stageCounter += 1;

      if (!base.isScratch && !base.digest) {
        const isStageRef = stages.slice(0, -1).some((s) => s.alias && s.alias.toLowerCase() === base.repo.toLowerCase());
        if (isStageRef) {
          currentStage.dependsOnStages.push(base.repo);
          edges.push({ from: base.repo, to: stageName, kind: 'FROM', line: ins.line });
        } else if (!base.tag || base.tag.toLowerCase() === 'latest') {
          rowFindings.push(addFinding('warning', 'security', 'unpinned-base', ins.line, stageName, `Base image "${base.raw}" uses ${base.tag ? ':latest' : 'no tag'}. Pin an explicit version tag or SHA256 digest.`));
        }
      }
    } else if (currentStage) {
      currentStage.instructionCount += 1;
      if (isLayer) currentStage.layerCount += 1;
    }

    const stName = currentStage ? currentStage.name : '(global)';

    if (ins.op === 'RUN') {
      if (currentStage) {
        currentStage.consecutiveRuns += 1;
        if (currentStage.consecutiveRuns === 2) {
          rowFindings.push(addFinding('warning', 'cache', 'consecutive-run', ins.line, stName, 'Consecutive RUN instructions create extra image layers. Combine related RUN steps with &&.'));
        }
      }
      if (PIPE_TO_SHELL_RE.test(ins.args)) {
        rowFindings.push(addFinding('error', 'security', 'pipe-to-shell', ins.line, stName, 'Piping remote curl/wget output directly into a shell is unsafe. Download, verify checksum, then execute.'));
      }
      if (/\bapt-get\s+install\b/i.test(ins.args)) {
        if (!/--no-install-recommends\b/i.test(ins.args)) {
          rowFindings.push(addFinding('warning', 'cache', 'apt-no-recommends', ins.line, stName, 'apt-get install without --no-install-recommends bloats image layers.'));
        }
        if (!/rm\s+-rf\s+\/var\/lib\/apt\/lists/i.test(ins.args)) {
          rowFindings.push(addFinding('warning', 'cache', 'apt-lists-cleanup', ins.line, stName, 'apt-get install does not clean /var/lib/apt/lists/* in the same layer.'));
        }
      }
      if (/\bpip3?\s+install\b/i.test(ins.args) && !/--no-cache-dir\b/i.test(ins.args)) {
        rowFindings.push(addFinding('warning', 'cache', 'pip-no-cache-dir', ins.line, stName, 'pip install without --no-cache-dir leaves wheel caches in the image layer.'));
      }
      if (/\bchmod\s+(-R\s+)?777\b/.test(ins.args)) {
        rowFindings.push(addFinding('warning', 'security', 'chmod-777', ins.line, stName, 'chmod 777 grants world-writable permissions inside the container image.'));
      }
      if (/\bsudo\b/.test(ins.args)) {
        rowFindings.push(addFinding('warning', 'security', 'sudo-usage', ins.line, stName, 'Avoid sudo inside Dockerfiles; switch users explicitly with USER.'));
      }
      if (currentStage && DEP_INSTALL_RE.test(ins.args)) {
        currentStage.depInstallAtLine = ins.line;
        if (currentStage.copiedAllAtLine && currentStage.copiedAllAtLine < ins.line) {
          rowFindings.push(addFinding('warning', 'cache', 'copy-before-install', ins.line, stName, `Dependency install on line ${ins.line} runs after broad COPY/ADD on line ${currentStage.copiedAllAtLine}. Copy lockfiles first so the dependency layer stays cached.`));
        }
      }
    } else if (currentStage && ins.op !== 'FROM') {
      currentStage.consecutiveRuns = 0;
    }

    if (ins.op === 'COPY' || ins.op === 'ADD') {
      const fromMatch = ins.args.match(/--from=([^\s]+)/i);
      const cleaned = ins.args.replace(/--[a-zA-Z0-9_-]+(?:=[^\s]+)?\s*/g, '').trim();
      if (fromMatch && currentStage) {
        const srcStage = fromMatch[1];
        currentStage.dependsOnStages.push(srcStage);
        edges.push({ from: srcStage, to: stName, kind: ins.op, line: ins.line });
      }
      if (ins.op === 'ADD' && /https?:\/\//i.test(cleaned)) {
        rowFindings.push(addFinding('error', 'security', 'add-remote-url', ins.line, stName, 'ADD with a remote URL skips checksum verification and prevents clean cache control. Use curl/wget with checksum checks or COPY.'));
      }
      const parts = cleaned.split(/\s+/).filter(Boolean);
      const src = parts[0] || '';
      if (currentStage && !fromMatch && (src === '.' || src === './' || src === './.')) {
        if (!currentStage.copiedAllAtLine) currentStage.copiedAllAtLine = ins.line;
      }
    }

    if (ins.op === 'USER' && currentStage) {
      const userVal = ins.args.split(/\s+/)[0] || '';
      currentStage.lastUser = userVal;
      if (/^(root|0)(:(root|0))?$/i.test(userVal)) {
        rowFindings.push(addFinding('error', 'security', 'user-root', ins.line, stName, 'USER root runs container processes with root privileges. Switch to a non-root user before runtime.'));
      }
    }

    if (ins.op === 'ENV' || ins.op === 'ARG') {
      const pairs = ins.args.match(/([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\s]+)/g) || [];
      if (!pairs.length) {
        const sp = ins.args.match(/^([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$/);
        if (sp) pairs.push(`${sp[1]}=${sp[2]}`);
      }
      for (const p of pairs) {
        const eq = p.indexOf('=');
        const key = p.slice(0, eq).trim();
        const val = p.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
        if (!currentStage && ins.op === 'ARG') globalArgs[key] = val;
        if (SECRET_KEY_RE.test(key) && val && !/^\$\{?[A-Za-z0-9_]+\}?$/.test(val)) {
          rowFindings.push(addFinding('error', 'security', 'plaintext-secret', ins.line, stName, `${ins.op} ${key} sets a plaintext secret value in image metadata. Use BuildKit --mount=type=secret or runtime env vars.`));
        }
      }
    }

    if (ins.op === 'HEALTHCHECK' && currentStage) {
      if (!/^NONE\b/i.test(ins.args)) currentStage.hasHealthcheck = true;
    }

    if (ins.op === 'EXPOSE' && currentStage) {
      const ports = ins.args.split(/\s+/).filter(Boolean);
      currentStage.exposedPorts.push(...ports);
    }

    rows.push({
      index: idx + 1,
      line: ins.line,
      stage: stName,
      op: ins.op,
      args: ins.args,
      isLayer,
      findings: rowFindings,
      errorCount: rowFindings.filter((f) => f.severity === 'error').length,
      warningCount: rowFindings.filter((f) => f.severity === 'warning').length,
      status: rowFindings.some((f) => f.severity === 'error') ? 'error' : (rowFindings.length ? 'warning' : 'ok'),
    });
  }

  // Resolve stage references & final-stage checks
  const stageByName = new Map();
  stages.forEach((s, i) => {
    stageByName.set(String(i), s);
    if (s.alias) stageByName.set(s.alias.toLowerCase(), s);
  });
  for (const e of edges) {
    const src = stageByName.get(String(e.from).toLowerCase());
    if (src) src.referencedBy.push(e.to);
  }
  const finalStage = stages[stages.length - 1] || null;
  if (finalStage && !finalStage.isScratch) {
    if (!finalStage.lastUser) {
      addFinding('warning', 'security', 'missing-user', finalStage.line, finalStage.name, `Final stage "${finalStage.name}" has no USER instruction and defaults to root.`);
    }
    if (!finalStage.hasHealthcheck) {
      addFinding('warning', 'security', 'missing-healthcheck', finalStage.line, finalStage.name, `Final stage "${finalStage.name}" has no HEALTHCHECK instruction.`);
    }
  }
  for (let sIdx = 0; sIdx < stages.length - 1; sIdx += 1) {
    const s = stages[sIdx];
    if (s.referencedBy.length === 0) {
      addFinding('warning', 'stages', 'unused-stage', s.line, s.name, `Stage "${s.name}" is never referenced by a later COPY --from or FROM.`);
    }
  }

  const layerCount = rows.filter((r) => r.isLayer).length;
  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const securityCount = findings.filter((f) => f.category === 'security').length;
  const cacheCount = findings.filter((f) => f.category === 'cache').length;

  return {
    fileName,
    directives,
    totalLines,
    stages,
    edges,
    rows,
    findings,
    finalStage: finalStage ? finalStage.name : '',
    stats: {
      stageCount: stages.length,
      instructionCount: rows.length,
      layerCount,
      edgeCount: edges.length,
      securityCount,
      cacheCount,
      errorCount,
      warningCount,
    },
  };
}

function buildAuditMarkdown(entries) {
  const lines = ['# Dockerfile Security & Layer-Cache Audit', ''];
  lines.push(`Dockerfiles audited: **${entries.length}**`, '');
  lines.push('| File | Stages | Instructions | Layers | Security | Cache | Errors | Warnings |');
  lines.push('| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |');
  for (const { fileName, parsed } of entries) {
    const s = parsed.stats;
    lines.push(`| ${fileName} | ${s.stageCount} | ${s.instructionCount} | ${s.layerCount} | ${s.securityCount} | ${s.cacheCount} | ${s.errorCount} | ${s.warningCount} |`);
  }
  lines.push('');
  for (const { fileName, parsed } of entries) {
    lines.push(`## ${fileName}`, '');
    lines.push(`- **Stages (${parsed.stages.length}):** ${parsed.stages.map((s) => `${s.name} (\`${s.baseImage}\`)`).join(' -> ')}`);
    lines.push(`- **Layers:** ${parsed.stats.layerCount} layer-creating instructions out of ${parsed.stats.instructionCount}`);
    if (parsed.findings.length) {
      lines.push('', '### Findings', '');
      for (const f of parsed.findings) {
        lines.push(`- **[${f.severity.toUpperCase()}] (${f.category}/${f.rule}) line ${f.line} [${f.stage}]:** ${f.message}`);
      }
    } else {
      lines.push('- All security and layer-cache checks passed.');
    }
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lines = ['# Dockerfile Comparison Report', ''];
  lines.push(`- **Left:** \`${leftName}\` (${left.stats.stageCount} stages, ${left.stats.layerCount} layers, ${left.stats.errorCount} errors, ${left.stats.warningCount} warnings)`);
  lines.push(`- **Right:** \`${rightName}\` (${right.stats.stageCount} stages, ${right.stats.layerCount} layers, ${right.stats.errorCount} errors, ${right.stats.warningCount} warnings)`, '');
  lines.push('## Summary Metrics', '');
  lines.push('| Metric | Left | Right | Delta |');
  lines.push('| --- | ---: | ---: | ---: |');
  const pair = (label, a, b) => `| ${label} | ${a} | ${b} | ${b - a >= 0 ? `+${b - a}` : b - a} |`;
  lines.push(pair('Stages', left.stats.stageCount, right.stats.stageCount));
  lines.push(pair('Instructions', left.stats.instructionCount, right.stats.instructionCount));
  lines.push(pair('Layer Instructions', left.stats.layerCount, right.stats.layerCount));
  lines.push(pair('Security Findings', left.stats.securityCount, right.stats.securityCount));
  lines.push(pair('Cache Findings', left.stats.cacheCount, right.stats.cacheCount));
  lines.push('');

  lines.push('## Base Image & Stage Changes', '');
  lines.push('| Stage | Left Base | Right Base |');
  lines.push('| --- | --- | --- |');
  const lMap = new Map(left.stages.map((s) => [s.name, s.baseImage]));
  const rMap = new Map(right.stages.map((s) => [s.name, s.baseImage]));
  for (const name of new Set([...lMap.keys(), ...rMap.keys()])) {
    lines.push(`| \`${name}\` | \`${lMap.get(name) || '(absent)'}\` | \`${rMap.get(name) || '(absent)'}\` |`);
  }
  lines.push('');

  const leftRules = new Set(left.findings.map((f) => `${f.rule}:${f.stage}`));
  const rightRules = new Set(right.findings.map((f) => `${f.rule}:${f.stage}`));
  const added = right.findings.filter((f) => !leftRules.has(`${f.rule}:${f.stage}`));
  const fixed = left.findings.filter((f) => !rightRules.has(`${f.rule}:${f.stage}`));
  lines.push(`## Finding Changes (+${added.length} new, -${fixed.length} resolved)`, '');
  for (const f of added) lines.push(`- **NEW [${f.severity.toUpperCase()}] ${f.rule} (${f.stage}):** ${f.message}`);
  for (const f of fixed) lines.push(`- **RESOLVED [${f.severity.toUpperCase()}] ${f.rule} (${f.stage}):** ${f.message}`);
  if (!added.length && !fixed.length) lines.push('No finding differences between the two Dockerfiles.');
  lines.push('');
  return `${lines.join('\n')}\n`;
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildInventoryCsv(parsed) {
  const header = ['index', 'line', 'stage', 'op', 'is_layer', 'status', 'args'].join(',');
  const rows = parsed.rows.map((r) => [
    r.index, r.line, r.stage, r.op, r.isLayer ? 'yes' : 'no', r.status, r.args,
  ].map(csvCell).join(','));
  return `${[header, ...rows].join('\n')}\n`;
}

function buildReportMarkdown(parsed, fileName) {
  const lines = [`# Dockerfile Build Report: ${fileName}`, ''];
  lines.push(`- **Stages:** ${parsed.stats.stageCount}`);
  lines.push(`- **Instructions:** ${parsed.stats.instructionCount} (${parsed.stats.layerCount} layers)`);
  lines.push(`- **Security / Cache Findings:** ${parsed.stats.securityCount} security, ${parsed.stats.cacheCount} cache`, '');
  lines.push('## Multi-Stage Build Graph', '');
  lines.push('| # | Stage | Base Image | Layers | User | Healthcheck | Referenced By |');
  lines.push('| ---: | --- | --- | ---: | --- | --- | --- |');
  for (const s of parsed.stages) {
    lines.push(`| ${s.index + 1} | \`${s.name}\` | \`${s.baseImage}\` | ${s.layerCount} | ${s.lastUser || '(root default)'} | ${s.hasHealthcheck ? 'yes' : 'no'} | ${s.referencedBy.join(', ') || (s.name === parsed.finalStage ? '(final)' : '(unused)')} |`);
  }
  lines.push('');
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parseBaseImage,
  parseLogicalInstructions,
  parseDockerfile,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildReportMarkdown,
};
