import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, Plus, RefreshCw } from 'lucide-react';
import { apiRequest } from '../services/api';

export const MonitoringPage: React.FC = () => {
  const [items, setItems] = useState<any[]>([]);
  const [alerts, setAlerts] = useState<any[]>([]);
  const [correlations, setCorrelations] = useState<any[]>([]);
  const [runningId, setRunningId] = useState<number | null>(null);
  const [msg, setMsg] = useState('');

  const loadAll = async () => {
    const [mRes, aRes, cRes] = await Promise.all([
      apiRequest<{ items: any[] }>('/monitoring/schedules'),
      apiRequest<{ alerts: any[] }>('/alerts'),
      apiRequest<{ correlations: any[] }>('/correlations'),
    ]);
    setItems(mRes.items);
    setAlerts(aRes.alerts);
    setCorrelations(cRes.correlations);
  };

  useEffect(() => {
    loadAll().catch(() => {});
  }, []);

  const handleIntervalChange = async (websiteId: number, intervalHours: number, enabled: boolean) => {
    await apiRequest(`/monitoring/schedules/${websiteId}`, {
      method: 'POST',
      body: JSON.stringify({ interval_hours: intervalHours, enabled }),
    });
    await loadAll();
  };

  const handleRunNow = async (websiteId: number) => {
    setRunningId(websiteId);
    setMsg('');
    try {
      const res = await apiRequest<{ comparison: { score_delta: number | null; new_findings: string[] } }>(
        `/monitoring/run-now/${websiteId}`,
        { method: 'POST' }
      );
      setMsg(
        `Reassessment complete. Score delta: ${res.comparison.score_delta ?? 0}, New findings: ${res.comparison.new_findings.length}.`
      );
      await loadAll();
    } catch (err: any) {
      setMsg(err.message);
    } finally {
      setRunningId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Continuous Monitoring</h1>
          <p className="text-sm dark:text-slate-400 text-slate-600 mt-0.5">
            Track your websites 24/7 for security changes, new assets, and correlated threats.
          </p>
        </div>
        <Link to="/scanner" className="dw-btn-primary">
          <Plus className="w-4 h-4" /> Add Website
        </Link>
      </div>

      {msg && (
        <div className="p-3 rounded-xl dark:bg-violet-500/15 bg-violet-100 text-violet-400 text-xs font-medium">{msg}</div>
      )}

      {/* Monitored Websites Table matching screenshot */}
      <div className="dw-card p-6">
        <h2 className="font-bold text-base mb-4">Monitored Websites</h2>
        {items.length === 0 ? (
          <p className="text-sm dark:text-slate-400 text-slate-500">No websites registered yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b dark:border-[#262E58] border-slate-200 dark:text-slate-400 text-slate-500">
                  <th className="py-2.5 pr-4">Website</th>
                  <th className="py-2.5 pr-4">Status</th>
                  <th className="py-2.5 pr-4">Interval</th>
                  <th className="py-2.5 pr-4">Last Checked</th>
                  <th className="py-2.5 pr-4">Alerts</th>
                  <th className="py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y dark:divide-[#262E58] divide-slate-200">
                {items.map((it) => (
                  <tr key={it.website.id}>
                    <td className="py-3 pr-4 font-semibold">{it.website.domain}</td>
                    <td className="py-3 pr-4">
                      <span
                        className={`px-2 py-0.5 rounded-full font-semibold ${
                          it.website.last_status === 'Secure'
                            ? 'bg-emerald-500/15 text-emerald-400'
                            : it.website.last_status
                            ? 'bg-amber-500/15 text-amber-400'
                            : 'bg-slate-500/15 text-slate-400'
                        }`}
                      >
                        {it.website.last_status || (it.website.is_verified ? 'Verified' : 'Unverified')}
                      </span>
                    </td>
                    <td className="py-3 pr-4">
                      <select
                        value={it.schedule.interval_hours}
                        onChange={(e) => handleIntervalChange(it.website.id, Number(e.target.value), it.schedule.enabled)}
                        className="dw-input py-1 px-2 w-auto text-xs"
                      >
                        <option value={1}>Every 1h</option>
                        <option value={6}>Every 6h</option>
                        <option value={24}>Every 24h</option>
                        <option value={168}>Weekly</option>
                      </select>
                    </td>
                    <td className="py-3 pr-4 dark:text-slate-400 text-slate-500">
                      {it.website.last_scanned_at ? new Date(it.website.last_scanned_at).toLocaleString() : 'Never'}
                    </td>
                    <td className="py-3 pr-4 font-bold">{it.alerts_count}</td>
                    <td className="py-3 text-right">
                      <button
                        type="button"
                        disabled={!it.website.is_verified || runningId === it.website.id}
                        onClick={() => handleRunNow(it.website.id)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-violet-600 text-white font-semibold disabled:opacity-40"
                      >
                        <RefreshCw className={`w-3 h-3 ${runningId === it.website.id ? 'animate-spin' : ''}`} />
                        Reassess
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Correlations + Recent Alerts */}
      <div className="grid lg:grid-cols-2 gap-6">
        <div className="dw-card p-6">
          <h2 className="font-bold text-base mb-4">Threat Correlations ({correlations.length})</h2>
          {correlations.length === 0 ? (
            <p className="text-sm dark:text-slate-400 text-slate-500">No cross-module correlations triggered.</p>
          ) : (
            <div className="space-y-3">
              {correlations.map((c) => (
                <div key={c.id} className="p-3.5 rounded-xl border dark:border-[#262E58] dark:bg-[#0B0F26] border-slate-200 bg-slate-50 text-xs space-y-1">
                  <div className="flex justify-between font-bold">
                    <span>{c.title}</span>
                    <span className="text-violet-400">Risk {c.risk_score}/100</span>
                  </div>
                  <p className="dark:text-slate-400 text-slate-600">{c.summary}</p>
                  <p className="text-[11px] dark:text-slate-500 text-slate-400">
                    Severity: {c.severity} &bull; Confidence: {Math.round(c.confidence * 100)}%
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="dw-card p-6">
          <h2 className="font-bold text-base mb-4">Recent Alerts</h2>
          {alerts.length === 0 ? (
            <p className="text-sm dark:text-slate-400 text-slate-500">No alerts generated yet.</p>
          ) : (
            <div className="space-y-3">
              {alerts.slice(0, 8).map((a) => (
                <div key={a.id} className="p-3 rounded-xl dark:bg-white/[0.03] bg-slate-50 flex items-start gap-3 text-xs">
                  <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                  <div>
                    <p className="font-semibold">{a.title}</p>
                    <p className="dark:text-slate-400 text-slate-600 mt-0.5">{a.message}</p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
