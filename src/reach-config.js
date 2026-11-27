'use strict';
module.exports = {
  prefix: 'zovoSupaview',
  triesKey: 'zovoSupaview.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditSupabase', title: 'Audit Supabase auth & RLS security', command: 'zovoSupaview.auditSupabase' },
    { id: 'diffConfigs', title: 'Compare two Supabase configs', command: 'zovoSupaview.diffConfigs' },
    { id: 'exportProjectSpec', title: 'Export Supabase service & port inventory', command: 'zovoSupaview.exportProjectSpec' },
  ],
};
