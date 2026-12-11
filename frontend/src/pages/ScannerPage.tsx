import React, { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  CheckCircle2,
  Clock,
  Globe,
  Loader2,
  Play,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { apiRequest } from '../services/api';

interface Website {
  id: number;
  domain: string;
  is_verified: boolean;
  verification_token: string;
  verification_method: string | null;
  last_score: number | null;
  last_status: string | null;
}

interface ScanSummary {
  id: number;
  website_id: number;
  domain: string;
  status: string;
  security_score: number | null;
  overall_status: string | null;
  started_at: string;
}

const ALL_CATEGORIES = [
  { id: 'tls', label: 'SSL/TLS Check' },
  { id: 'headers', label: 'Security Headers' },
  { id: 'dns', label: 'DNS & Email Records' },
  { id: 'subdomains', label: 'CT Subdomain Discovery' },
  { id: 'misconfig', label: 'Misconfiguration Scan' },
  { id: 'whois', label: 'WHOIS & Domain Lock' },
  { id: 'fingerprint', label: 'CMS & JS Fingerprinting' },
  { id: 'uptime', label: 'Uptime & Latency' },
];

export const ScannerPage: React.FC = () => {
  const navigate = useNavigate();
  const [domainInput, setDomainInput] = useState('');
  const [websites, setWebsites] = useState<Website[]>([]);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [selectedSiteId, setSelectedSiteId] = useState<number | null>(null);
  const [categories, setCategories] = useState<string[]>(ALL_CATEGORIES.map((c) => c.id));
  const [statusMsg, setStatusMsg] = useState('');
  const [errorMsg, setErrorMsg] = useState('');
  const [scanning, setScanning] = useState(false);

  const loadData = async () => {
    const [wRes, sRes] = await Promise.all([
      apiRequest<{ websites: Website[] }>('/websites'),
      apiRequest<{ scans: ScanSummary[] }>('/scans'),
    ]);
    setWebsites(wRes.websites);
    setScans(sRes.scans);
    if (wRes.websites.length > 0 && !selectedSiteId) {
      setSelectedSiteId(wRes.websites[0].id);
    }
  };

  useEffect(() => {
    loadData().catch(() => {});
  }, []);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg('');
    setStatusMsg('');
    try {
      const res = await apiRequest<{ website: Website }>('/websites', {
        method: 'POST',
        body: JSON.stringify({ domain: domainInput }),
      });
      setDomainInput('');
      setSelectedSiteId(res.website.id);
      setStatusMsg(`Added ${res.website.domain}. Click Start Scan to run your assessment.`);
      await loadData();
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const handleStartScan = async () => {
    if (!selectedSiteId) return;
    setErrorMsg('');
    setStatusMsg('');
    setScanning(true);
    try {
      const res = await apiRequest<{ scan: { id: number } }>('/scans', {
        method: 'POST',
        body: JSON.stringify({ website_id: selectedSiteId, categories }),
      });
      navigate(`/scans/${res.scan.id}`);
    } catch (err: any) {
      setErrorMsg(err.message);
    } finally {
      setScanning(false);
    }
  };

  const handleDeleteSite = async (id: number) => {
    await apiRequest(`/websites/${id}`, { method: 'DELETE' });
    if (selectedSiteId === id) setSelectedSiteId(null);
    await loadData();
  };

  const toggleCat = (id: string) => {
    setCategories((prev) => (prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id]));
  };

  const selectedSite = websites.find((w) => w.id === selectedSiteId) || null;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Scan Website</h1>
        <p className="text-sm dark:text-slate-400 text-slate-600 mt-0.5">
          Analyze your verified website for security risks, misconfigurations, and TLS/header weaknesses.
        </p>
      </div>

      {errorMsg && (
        <div className="p-3.5 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-400 text-sm">{errorMsg}</div>
      )}
      {statusMsg && (
        <div className="p-3.5 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 text-sm">{statusMsg}</div>
      )}

      {/* Register & Start Scan Card */}
      <div className="dw-card p-6 space-y-5">
        <form onSubmit={handleRegister} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Globe className="w-4 h-4 absolute left-3.5 top-3.5 dark:text-slate-400 text-slate-500" />
            <input
              type="text"
              required
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="Enter website domain (e.g. example.com)"
              className="dw-input pl-10"
            />
          </div>
          <button type="submit" className="dw-btn-primary shrink-0">
            Add Website
          </button>
        </form>

        {/* Assessment Categories */}
        <div>
          <p className="text-xs font-semibold uppercase tracking-wider dark:text-slate-400 text-slate-500 mb-2.5">
            Assessment Categories
          </p>
          <div className="flex flex-wrap gap-3">
            {ALL_CATEGORIES.map((cat) => (
              <label
                key={cat.id}
                className="inline-flex items-center gap-2 px-3 py-2 rounded-xl border text-xs font-medium cursor-pointer dark:border-[#262E58] dark:bg-[#0B0F26] border-slate-200 bg-slate-50"
              >
                <input
                  type="checkbox"
                  checked={categories.includes(cat.id)}
                  onChange={() => toggleCat(cat.id)}
                  className="rounded text-violet-600 focus:ring-violet-500"
                />
                {cat.label}
              </label>
            ))}
          </div>
        </div>

        {/* Registered Websites & Verification */}
        {websites.length > 0 && (
          <div className="pt-4 border-t dark:border-[#262E58] border-slate-200 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <label className="text-sm font-medium">Target Website:</label>
                <select
                  value={selectedSiteId ?? ''}
                  onChange={(e) => setSelectedSiteId(Number(e.target.value))}
                  className="dw-input w-auto min-w-[200px]"
                >
                  {websites.map((w) => (
                    <option key={w.id} value={w.id}>
                      {w.domain}
                    </option>
                  ))}
                </select>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!selectedSite || scanning}
                  onClick={handleStartScan}
                  className="dw-btn-primary"
                >
                  {scanning ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                  {scanning ? 'Scanning...' : 'Start Scan'}
                </button>
                {selectedSite && (
                  <button
                    type="button"
                    onClick={() => handleDeleteSite(selectedSite.id)}
                    className="p-2.5 rounded-xl border dark:border-[#262E58] border-slate-200 text-rose-500 hover:bg-rose-500/10"
                    title="Remove website"
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Scan History */}
      <div className="dw-card p-6">
        <h2 className="font-bold text-base mb-4">Scan History</h2>
        {scans.length === 0 ? (
          <p className="text-sm dark:text-slate-400 text-slate-500">No scans run yet.</p>
        ) : (
          <div className="divide-y dark:divide-[#262E58] divide-slate-200">
            {scans.map((s) => (
              <div key={s.id} className="py-3 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3">
                  {s.status === 'completed' ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-500" />
                  ) : (
                    <Clock className="w-4 h-4 text-amber-500" />
                  )}
                  <div>
                    <p className="text-sm font-semibold">{s.domain}</p>
                    <p className="text-xs dark:text-slate-400 text-slate-500">
                      {new Date(s.started_at).toLocaleString()} &bull; {s.overall_status || s.status}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-3">
                  {s.security_score !== null && (
                    <span className="text-sm font-bold px-2.5 py-1 rounded-lg dark:bg-violet-500/15 dark:text-violet-300 bg-violet-100 text-violet-700">
                      {s.security_score}%
                    </span>
                  )}
                  <Link to={`/scans/${s.id}`} className="text-xs font-semibold text-violet-500 hover:underline">
                    View Report
                  </Link>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
