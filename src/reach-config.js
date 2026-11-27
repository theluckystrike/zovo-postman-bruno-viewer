'use strict';
module.exports = {
  prefix: 'zovoPostbruno',
  triesKey: 'zovoPostbruno.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditApiCollection', title: 'Audit API collection security', command: 'zovoPostbruno.auditApiCollection' },
    { id: 'diffApiCollections', title: 'Compare two API collections', command: 'zovoPostbruno.diffApiCollections' },
    { id: 'exportApiInventory', title: 'Export API inventory and cURL', command: 'zovoPostbruno.exportApiInventory' },
  ],
};
