'use strict';
module.exports = {
  prefix: 'zovoDocker',
  triesKey: 'zovoDocker.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditDockerfile', title: 'Audit Dockerfile security and layer cache', command: 'zovoDocker.auditDockerfile' },
    { id: 'diffDockerfiles', title: 'Compare two Dockerfiles', command: 'zovoDocker.diffDockerfiles' },
    { id: 'exportBuildReport', title: 'Export Dockerfile stages and inventory', command: 'zovoDocker.exportBuildReport' },
  ],
};
