'use strict';
// View model for Dockerfile Security & Layers: pagination, search/filter, stages, edges and findings.

class DockerfileViewModel {
  constructor(parsed, name, fileSize) {
    this.parsed = parsed;
    this.name = name;
    this.fileSize = fileSize;
    this.filter = { text: '', status: '' };
    this.filtered = parsed.rows.slice();
  }

  summary() {
    const p = this.parsed;
    const s = p.stats;
    return {
      name: this.name,
      fileSize: this.fileSize,
      totalLines: p.totalLines,
      finalStage: p.finalStage,
      stageCount: s.stageCount,
      instructionCount: s.instructionCount,
      layerCount: s.layerCount,
      edgeCount: s.edgeCount,
      securityCount: s.securityCount,
      cacheCount: s.cacheCount,
      errorCount: s.errorCount,
      warningCount: s.warningCount,
      stages: p.stages,
      edges: p.edges,
      findings: p.findings,
    };
  }

  totalCount() {
    return this.parsed.rows.length;
  }

  count() {
    return this.filtered.length;
  }

  setFilter(f) {
    const text = f && typeof f.text === 'string' ? f.text.trim().toLowerCase() : '';
    const status = f && typeof f.status === 'string' ? f.status.trim() : '';
    this.filter = { text, status };
    this.filtered = this.parsed.rows.filter((r) => {
      if (status === 'layers' && !r.isLayer) return false;
      if (status === 'error' && r.status !== 'error') return false;
      if (status === 'warning' && r.status !== 'warning') return false;
      if (status === 'ok' && r.status !== 'ok') return false;
      if (text) {
        const hay = `${r.op} ${r.stage} ${r.args} ${r.line}`.toLowerCase();
        if (!hay.includes(text)) return false;
      }
      return true;
    });
    return this.filtered.length;
  }

  rows(from, limit) {
    const start = Math.max(0, Number(from) || 0);
    const n = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.filtered.slice(start, start + n).map((r) => ({
      index: r.index,
      line: r.line,
      stage: r.stage,
      op: r.op,
      args: r.args,
      isLayer: r.isLayer,
      errorCount: r.errorCount,
      warningCount: r.warningCount,
      status: r.status,
    }));
  }

  detail(index) {
    const r = this.parsed.rows.find((x) => x.index === index) || this.parsed.rows[0] || null;
    if (!r) return null;
    const stage = this.parsed.stages.find((s) => s.name === r.stage) || null;
    return {
      index: r.index,
      line: r.line,
      stage: r.stage,
      op: r.op,
      args: r.args,
      isLayer: r.isLayer,
      status: r.status,
      findings: r.findings,
      stageInfo: stage,
    };
  }
}

module.exports = { DockerfileViewModel };
