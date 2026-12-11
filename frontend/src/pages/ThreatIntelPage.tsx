import React, { useEffect, useState } from 'react';
import { RefreshCw, Search, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../services/api';

interface LookupResult {
  query: string;
  match_classification: string;
  threats_found: boolean;
  reputation_score: number;
  malicious_reports: number;
  sources_checked: string[];
  last_checked: string;
  matched_assets: Array<{ asset_type: string; value: string; resolved_ip: string | null }>;
  indicators: Array<{
    id: number;
    indicator_type: string;
    indicator_value: string;
    source: string;
    threat_type: string;
    malware_family: string | null;
    confidence: number;
    severity: string;
  }>;
}

export const ThreatIntelPage: React.FC = () => {
  const [query, setQuery] = useState('');
  const [result, setResult] = useState<LookupResult | null>(null);
  const [recentIocs, setRecentIocs] = useState<any[]>([]);
  const [syncing, setSyncing] = useState(false);
  const [syncMsg, setSyncMsg] = useState('');

  const loadIndicators = () => {
    apiRequest<{ indicators: any[] }>('/threat-intel/indicators?limit=15')
      .then((res) => setRecentIocs(res.indicators))
      .catch(() => {});
  };

  useEffect(() => {
    loadIndicators();
  }, []);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!query.trim()) return;
    const res = await apiRequest<LookupResult>(`/threat-intel/lookup?query=${encodeURIComponent(query.trim())}`);
    setResult(res);
  };

  const handleSync = async () => {
    setSyncing(true);
    setSyncMsg('');
    try {
      const res = await apiRequest<{ added_total: number; feeds: Record<string, { status: string }> }>('/threat-intel/sync', {
        method: 'POST',
      });
      const okCount = Object.values(res.feeds).filter((f) => f.status === 'ok').length;
      setSyncMsg(`Synced ${okCount}/5 public feeds (${res.added_total} new IOCs normalized).`);
      loadIndicators();
    } catch (err: any) {
      setSyncMsg(`Feed sync note: ${err.message}`);
    } finally {
      setSyncing(false);
    }
  };

  const handleLoadFixtures = async () => {
    const res = await apiRequest<{ added: number; note: string }>('/threat-intel/demo-fixtures', { method: 'POST' });
    setSyncMsg(res.note);
    loadIndicators();
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Threat Intelligence</h1>
          <p className="text-sm dark:text-slate-400 text-slate-600 mt-0.5">
            Check if a domain, IP, or URL is associated with known threats across public feeds.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={handleLoadFixtures}
            className="px-3.5 py-2 rounded-xl text-xs font-semibold border dark:border-[#262E58] border-slate-300"
          >
            Load Offline Fixtures
          </button>
          <button type="button" onClick={handleSync} disabled={syncing} className="dw-btn-primary py-2 text-xs">
            <RefreshCw className={`w-3.5 h-3.5 ${syncing ? 'animate-spin' : ''}`} />
            {syncing ? 'Syncing Feeds...' : 'Sync Public Feeds'}
          </button>
        </div>
      </div>

      {syncMsg && (
        <div className="p-3 rounded-xl dark:bg-violet-500/15 bg-violet-100 text-violet-400 text-xs font-medium">
          {syncMsg}
        </div>
      )}

      {/* Search Bar matching screenshot */}
      <div className="dw-card p-6 space-y-5">
        <form onSubmit={handleLookup} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 absolute left-3.5 top-3.5 dark:text-slate-400 text-slate-500" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="example.com or 8.8.8.8"
              className="dw-input pl-10"
            />
          </div>
          <button type="submit" className="dw-btn-primary px-6">
            Check
          </button>
        </form>

        {result && (
          <div className="p-5 rounded-2xl border dark:bg-[#0B0F26] dark:border-[#262E58] bg-slate-50 border-slate-200 space-y-4">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div>
                <span className="text-xs dark:text-slate-400 text-slate-500">Analysis Result</span>
                <h3 className="text-base font-bold">{result.query}</h3>
              </div>
              <span className="text-xs px-2.5 py-1 rounded-full dark:bg-white/5 bg-white border dark:border-[#262E58] border-slate-200">
                Classification: {result.match_classification.replace(/_/g, ' ')}
              </span>
            </div>

            <div
              className={`p-4 rounded-xl border flex items-center gap-3 ${
                result.threats_found
                  ? 'bg-rose-500/15 border-rose-500/30 text-rose-400'
                  : 'bg-emerald-500/15 border-emerald-500/30 text-emerald-400'
              }`}
            >
              {result.threats_found ? <ShieldAlert className="w-6 h-6 shrink-0" /> : <ShieldCheck className="w-6 h-6 shrink-0" />}
              <div>
                <p className="font-bold text-sm">
                  {result.threats_found ? 'Threat Indicator Match Found' : 'No Threats Found'}
                </p>
                <p className="text-xs opacity-90">
                  {result.threats_found
                    ? `Matched ${result.malicious_reports} indicator(s). Review source attribution and confidence before concluding compromise.`
                    : 'This indicator is not present in collected threat intelligence feeds.'}
                </p>
              </div>
            </div>

            <div className="grid sm:grid-cols-2 gap-3 text-xs">
              <div className="p-3 rounded-xl dark:bg-white/[0.03] bg-white border dark:border-[#262E58] border-slate-200 flex justify-between">
                <span className="dark:text-slate-400 text-slate-500">Reputation Score</span>
                <span className="font-bold">{result.reputation_score} / 100</span>
              </div>
              <div className="p-3 rounded-xl dark:bg-white/[0.03] bg-white border dark:border-[#262E58] border-slate-200 flex justify-between">
                <span className="dark:text-slate-400 text-slate-500">Malicious Reports</span>
                <span className="font-bold">{result.malicious_reports}</span>
              </div>
              <div className="p-3 rounded-xl dark:bg-white/[0.03] bg-white border dark:border-[#262E58] border-slate-200 flex justify-between">
                <span className="dark:text-slate-400 text-slate-500">Data Sources Checked</span>
                <span className="font-medium text-right">{result.sources_checked.join(', ')}</span>
              </div>
              <div className="p-3 rounded-xl dark:bg-white/[0.03] bg-white border dark:border-[#262E58] border-slate-200 flex justify-between">
                <span className="dark:text-slate-400 text-slate-500">Last Checked</span>
                <span className="font-medium">{new Date(result.last_checked).toLocaleString()}</span>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Collected Indicators Table */}
      <div className="dw-card p-6">
        <h2 className="font-bold text-base mb-4">Collected Threat Indicators ({recentIocs.length})</h2>
        {recentIocs.length === 0 ? (
          <p className="text-sm dark:text-slate-400 text-slate-500">
            No indicators cached yet. Click &ldquo;Sync Public Feeds&rdquo; or &ldquo;Load Offline Fixtures&rdquo;.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b dark:border-[#262E58] border-slate-200 dark:text-slate-400 text-slate-500">
                  <th className="py-2 pr-4">Type</th>
                  <th className="py-2 pr-4">Indicator</th>
                  <th className="py-2 pr-4">Source</th>
                  <th className="py-2 pr-4">Threat</th>
                  <th className="py-2">Confidence</th>
                </tr>
              </thead>
              <tbody className="divide-y dark:divide-[#262E58] divide-slate-200">
                {recentIocs.map((ioc) => (
                  <tr key={ioc.id}>
                    <td className="py-2.5 pr-4 uppercase font-semibold text-violet-400">{ioc.indicator_type}</td>
                    <td className="py-2.5 pr-4 font-mono max-w-[260px] truncate">{ioc.indicator_value}</td>
                    <td className="py-2.5 pr-4">{ioc.source}</td>
                    <td className="py-2.5 pr-4">{ioc.malware_family || ioc.threat_type || '—'}</td>
                    <td className="py-2.5">{Math.round((ioc.confidence || 0.8) * 100)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
