import React, { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import {
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Download,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import { apiRequest, downloadWithAuth } from '../services/api';

interface Finding {
  id: number;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  confidence: number;
  evidence: string;
  affected_asset: string;
  why_it_matters: string;
  remediation: string;
  example_config: string | null;
  verification_steps: string | null;
  status: string;
  detected_at: string;
}

interface ScanDetail {
  id: number;
  website_id: number;
  domain: string;
  status: string;
  security_score: number;
  overall_status: string;
  summary: {
    severity_counts?: Record<string, number>;
    resolved_ips?: string[];
    assets_discovered?: number;
  };
  completed_at: string;
  findings: Finding[];
  observations: Array<{ id: number; category: string; key: string; value: any }>;
}

const SEV_BADGE: Record<string, string> = {
  critical: 'bg-rose-500/20 text-rose-400 border-rose-500/30',
  high: 'bg-orange-500/20 text-orange-400 border-orange-500/30',
  medium: 'bg-amber-500/20 text-amber-400 border-amber-500/30',
  low: 'bg-sky-500/20 text-sky-400 border-sky-500/30',
  info: 'bg-slate-500/20 text-slate-400 border-slate-500/30',
};

export const ScanResultsPage: React.FC = () => {
  const { scanId } = useParams();
  const navigate = useNavigate();
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [tab, setTab] = useState<'findings' | 'recommendations' | 'technical'>('findings');
  const [sevFilter, setSevFilter] = useState<string>('all');
  const [expandedId, setExpandedId] = useState<number | null>(null);
  const [rescanning, setRescanning] = useState(false);

  const loadScan = async () => {
    const res = await apiRequest<{ scan: ScanDetail }>(`/scans/${scanId}`);
    setScan(res.scan);
  };

  useEffect(() => {
    loadScan().catch(() => {});
  }, [scanId]);

  const handleRescan = async () => {
    if (!scan) return;
    setRescanning(true);
    try {
      const res = await apiRequest<{ scan: { id: number } }>('/scans', {
        method: 'POST',
        body: JSON.stringify({ website_id: scan.website_id }),
      });
      navigate(`/scans/${res.scan.id}`);
    } finally {
      setRescanning(false);
    }
  };

  const toggleResolved = async (f: Finding) => {
    const next = f.status === 'resolved' ? 'open' : 'resolved';
    await apiRequest(`/findings/${f.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status: next }),
    });
    await loadScan();
  };

  if (!scan) {
    return <div className="py-12 text-center text-sm dark:text-slate-400 text-slate-500">Loading scan report...</div>;
  }

  const counts = scan.summary?.severity_counts || {};
  const filteredFindings = scan.findings.filter((f) => sevFilter === 'all' || f.severity === sevFilter);
  const score = scan.security_score ?? 0;
  const strokeDash = 2 * Math.PI * 44;
  const strokeOffset = strokeDash - (score / 100) * strokeDash;
  const obsMap = Object.fromEntries((scan.observations || []).map((o) => [o.key, o.value]));
  const uptimeObs = obsMap.uptime_latency;
  const whoisObs = obsMap.whois_rdap;
  const techObs: Array<{ name: string; version: string; cves?: string[] }> = obsMap.tech_fingerprint || [];

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <Link to="/scanner" className="inline-flex items-center gap-1 text-xs font-medium text-violet-500 hover:underline mb-1">
            <ArrowLeft className="w-3.5 h-3.5" /> Back to Scanner
          </Link>
          <h1 className="text-2xl font-bold">Scan Results: {scan.domain}</h1>
          <p className="text-xs dark:text-slate-400 text-slate-500 mt-0.5">
            Scanned on {scan.completed_at ? new Date(scan.completed_at).toLocaleString() : 'N/A'}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => downloadWithAuth(`/scans/${scan.id}/export?format=csv`, `darkwatch-scan-${scan.id}.csv`)}
            className="px-3.5 py-2 rounded-xl text-xs font-semibold border dark:border-[#262E58] dark:hover:bg-white/5 border-slate-300 hover:bg-slate-100 inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> CSV
          </button>
          <button
            type="button"
            onClick={() => downloadWithAuth(`/scans/${scan.id}/export?format=json`, `darkwatch-scan-${scan.id}.json`)}
            className="px-3.5 py-2 rounded-xl text-xs font-semibold border dark:border-[#262E58] dark:hover:bg-white/5 border-slate-300 hover:bg-slate-100 inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> JSON
          </button>
          <button type="button" onClick={handleRescan} disabled={rescanning} className="dw-btn-primary py-2 text-xs">
            <RefreshCw className={`w-3.5 h-3.5 ${rescanning ? 'animate-spin' : ''}`} />
            Rescan
          </button>
        </div>
      </div>

      {/* Score Gauge + Overall Status matching screenshot */}
      <div className="grid md:grid-cols-3 gap-6">
        <div className="dw-card p-6 flex items-center gap-5">
          <div className="relative w-28 h-28 shrink-0">
            <svg className="w-full h-full -rotate-90" viewBox="0 0 100 100">
              <circle cx="50" cy="50" r="44" stroke="rgba(148,163,184,0.2)" strokeWidth="9" fill="none" />
              <circle
                cx="50"
                cy="50"
                r="44"
                stroke={score >= 80 ? '#10B981' : score >= 55 ? '#F59E0B' : '#EF4444'}
                strokeWidth="9"
                strokeLinecap="round"
                fill="none"
                strokeDasharray={strokeDash}
                strokeDashoffset={strokeOffset}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-2xl font-extrabold">{score}%</span>
              <span className="text-[10px] dark:text-slate-400 text-slate-500">Security Score</span>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2 flex-1 text-xs">
            <div className="p-2 rounded-lg dark:bg-white/5 bg-slate-50">
              <span className="font-bold text-rose-400">{counts.critical || 0}</span> Critical
            </div>
            <div className="p-2 rounded-lg dark:bg-white/5 bg-slate-50">
              <span className="font-bold text-orange-400">{counts.high || 0}</span> High
            </div>
            <div className="p-2 rounded-lg dark:bg-white/5 bg-slate-50">
              <span className="font-bold text-amber-400">{counts.medium || 0}</span> Medium
            </div>
            <div className="p-2 rounded-lg dark:bg-white/5 bg-slate-50">
              <span className="font-bold text-sky-400">{counts.low || 0}</span> Low
            </div>
          </div>
        </div>

        <div className="md:col-span-2 dw-card p-6 flex flex-col justify-center">
          <div className="flex items-center gap-2 text-xs uppercase tracking-wider dark:text-slate-400 text-slate-500 mb-1">
            Overall Status
          </div>
          <div className="flex items-center gap-3 mb-2">
            <ShieldCheck className={`w-7 h-7 ${score >= 80 ? 'text-emerald-500' : score >= 55 ? 'text-amber-500' : 'text-rose-500'}`} />
            <span className="text-2xl font-bold">{scan.overall_status}</span>
          </div>
          <p className="text-sm dark:text-slate-300 text-slate-600">
            {scan.findings.length === 0
              ? 'No issues detected in the selected assessment categories.'
              : `Detected ${scan.findings.length} observation(s) across ${scan.summary?.assets_discovered ?? 1} discovered asset(s). Review the prioritized remediation steps below.`}
          </p>
        </div>
      </div>

      {/* Uptime/Latency, WHOIS/Lock, and CMS/JS Fingerprint Cards */}
      {(uptimeObs || whoisObs || techObs.length > 0) && (
        <div className="grid md:grid-cols-3 gap-4">
          {uptimeObs && (
            <div className="dw-card p-5 space-y-1.5 text-xs">
              <p className="font-bold uppercase tracking-wider text-violet-400">Uptime &amp; Latency (TTFB)</p>
              <p className="text-lg font-extrabold">
                HTTP {uptimeObs.status_code} &bull; {uptimeObs.latency_ms} ms
              </p>
              <p className="dark:text-slate-400 text-slate-600">Rating: {uptimeObs.rating}</p>
            </div>
          )}

          {whoisObs && (
            <div className="dw-card p-5 space-y-1.5 text-xs">
              <p className="font-bold uppercase tracking-wider text-violet-400">WHOIS &amp; Registrar Lock</p>
              <p className="text-sm font-bold truncate">{whoisObs.registrar || 'Registrar unavailable'}</p>
              <p className="dark:text-slate-400 text-slate-600">
                {whoisObs.days_until_expiry !== null && whoisObs.days_until_expiry !== undefined
                  ? `Expires in ${whoisObs.days_until_expiry} days`
                  : 'Expiry date unavailable'}
                {' • '}
                {whoisObs.transfer_locked === true
                  ? 'Transfer Locked'
                  : whoisObs.transfer_locked === false
                  ? 'Unlocked'
                  : 'Lock Unknown'}
              </p>
            </div>
          )}

          <div className="dw-card p-5 space-y-1.5 text-xs">
            <p className="font-bold uppercase tracking-wider text-violet-400">CMS &amp; JS Libraries</p>
            {techObs.length === 0 ? (
              <p className="dark:text-slate-400 text-slate-600">No public CMS/JS signatures detected.</p>
            ) : (
              <div className="flex flex-wrap gap-1.5 pt-0.5">
                {techObs.map((t, idx) => (
                  <span
                    key={idx}
                    className={`px-2 py-0.5 rounded-md font-semibold ${
                      t.cves && t.cves.length > 0
                        ? 'bg-rose-500/20 text-rose-400'
                        : 'dark:bg-white/10 bg-slate-100'
                    }`}
                  >
                    {t.name} {t.version !== t.name ? t.version : ''}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tabs + Filter */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl p-1 border dark:bg-[#0D1128] dark:border-[#262E58] bg-white border-slate-200">
          {(['findings', 'recommendations', 'technical'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTab(t)}
              className={`px-4 py-1.5 rounded-lg text-xs font-semibold capitalize transition-colors ${
                tab === t ? 'bg-violet-600 text-white' : 'dark:text-slate-400 text-slate-600'
              }`}
            >
              {t === 'technical' ? 'Technical Details' : t}
            </button>
          ))}
        </div>

        {tab !== 'technical' && (
          <select
            value={sevFilter}
            onChange={(e) => setSevFilter(e.target.value)}
            className="dw-input w-auto text-xs"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Informational</option>
          </select>
        )}
      </div>

      {/* Tab Content */}
      {tab === 'technical' ? (
        <div className="dw-card p-6 space-y-4">
          {scan.observations.map((obs) => (
            <div key={obs.id} className="p-4 rounded-xl border dark:border-[#262E58] dark:bg-[#0B0F26] border-slate-200 bg-slate-50">
              <p className="text-xs font-bold uppercase text-violet-500 mb-1">
                {obs.category} &bull; {obs.key}
              </p>
              <pre className="text-xs overflow-x-auto dark:text-slate-300 text-slate-700">
                {JSON.stringify(obs.value, null, 2)}
              </pre>
            </div>
          ))}
        </div>
      ) : (
        <div className="space-y-3">
          {filteredFindings.length === 0 ? (
            <div className="dw-card p-8 text-center text-sm dark:text-slate-400 text-slate-500">
              No findings match the current filter.
            </div>
          ) : (
            filteredFindings.map((f) => {
              const isExpanded = expandedId === f.id || tab === 'recommendations';
              return (
                <div key={f.id} className="dw-card p-5">
                  <div
                    className="flex items-center justify-between gap-4 cursor-pointer"
                    onClick={() => setExpandedId(expandedId === f.id ? null : f.id)}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase border ${SEV_BADGE[f.severity] || SEV_BADGE.info}`}>
                        {f.severity}
                      </span>
                      <span className="font-semibold text-sm truncate">{f.title}</span>
                      {f.status === 'resolved' && (
                        <span className="inline-flex items-center gap-1 text-[11px] text-emerald-500 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> Resolved
                        </span>
                      )}
                    </div>
                    {isExpanded ? <ChevronUp className="w-4 h-4 shrink-0" /> : <ChevronDown className="w-4 h-4 shrink-0" />}
                  </div>

                  {isExpanded && (
                    <div className="mt-4 pt-4 border-t dark:border-[#262E58] border-slate-200 space-y-3 text-xs">
                      <p className="dark:text-slate-300 text-slate-700">{f.description}</p>
                      <div className="grid sm:grid-cols-2 gap-3">
                        <div className="p-3 rounded-xl dark:bg-[#0B0F26] bg-slate-50">
                          <span className="font-semibold text-violet-400 block mb-1">Evidence &amp; Affected Asset</span>
                          <p className="break-all dark:text-slate-300 text-slate-700">{f.affected_asset}</p>
                          <p className="mt-1 dark:text-slate-400 text-slate-600">{f.evidence}</p>
                        </div>
                        <div className="p-3 rounded-xl dark:bg-[#0B0F26] bg-slate-50">
                          <span className="font-semibold text-violet-400 block mb-1">Why It Matters</span>
                          <p className="dark:text-slate-300 text-slate-700">{f.why_it_matters}</p>
                        </div>
                      </div>
                      <div className="p-3 rounded-xl dark:bg-emerald-500/10 bg-emerald-50 border dark:border-emerald-500/20 border-emerald-200">
                        <span className="font-semibold text-emerald-500 block mb-1">Recommended Remediation</span>
                        <p className="dark:text-slate-200 text-slate-800">{f.remediation}</p>
                        {f.example_config && (
                          <pre className="mt-2 p-2 rounded-lg dark:bg-black/40 bg-white overflow-x-auto text-[11px]">
                            {f.example_config}
                          </pre>
                        )}
                        {f.verification_steps && (
                          <p className="mt-2 dark:text-slate-400 text-slate-600">
                            <strong>Post-remediation verification:</strong> {f.verification_steps}
                          </p>
                        )}
                      </div>
                      <div className="flex items-center justify-between pt-1">
                        <span className="dark:text-slate-500 text-slate-400">
                          Confidence: {Math.round(f.confidence * 100)}% &bull; Detected: {new Date(f.detected_at).toLocaleString()}
                        </span>
                        <button
                          type="button"
                          onClick={() => toggleResolved(f)}
                          className="px-3 py-1 rounded-lg font-semibold border dark:border-[#262E58] border-slate-300 hover:border-violet-500"
                        >
                          {f.status === 'resolved' ? 'Reopen Finding' : 'Mark Resolved'}
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      )}
    </div>
  );
};
