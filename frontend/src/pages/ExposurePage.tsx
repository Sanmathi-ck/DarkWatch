import React, { useEffect, useState } from 'react';
import { AlertCircle, SearchCheck } from 'lucide-react';
import { apiRequest } from '../services/api';

export const ExposurePage: React.FC = () => {
  const [queryType, setQueryType] = useState<'email' | 'domain'>('email');
  const [queryValue, setQueryValue] = useState('');
  const [useSynthetic, setUseSynthetic] = useState(false);
  const [response, setResponse] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [liveConfigured, setLiveConfigured] = useState(false);

  const loadHistory = () => {
    apiRequest<{ live_provider_configured: boolean; records: any[] }>('/exposure/history')
      .then((res) => {
        setHistory(res.records);
        setLiveConfigured(res.live_provider_configured);
      })
      .catch(() => {});
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleCheck = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await apiRequest('/exposure/check', {
      method: 'POST',
      body: JSON.stringify({
        query_type: queryType,
        query_value: queryValue,
        use_synthetic_fixture: useSynthetic,
      }),
    });
    setResponse(res);
    loadHistory();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Digital Exposure Monitoring</h1>
        <p className="text-sm dark:text-slate-400 text-slate-600 mt-0.5">
          Check email or domain breach exposure online for free via XposedOrNot{liveConfigured ? ' / Have I Been Pwned' : ''}.
        </p>
      </div>

      <div className="dw-card p-6 space-y-4">
        <form onSubmit={handleCheck} className="space-y-4">
          <div className="flex flex-col sm:flex-row gap-3">
            <select
              value={queryType}
              onChange={(e) => setQueryType(e.target.value as 'email' | 'domain')}
              className="dw-input sm:w-36"
            >
              <option value="email">Email</option>
              <option value="domain">Domain</option>
            </select>
            <input
              type="text"
              required
              value={queryValue}
              onChange={(e) => setQueryValue(e.target.value)}
              placeholder={queryType === 'email' ? 'security@example.com' : 'example.com'}
              className="dw-input flex-1"
            />
            <button type="submit" className="dw-btn-primary">
              <SearchCheck className="w-4 h-4" /> Check Exposure
            </button>
          </div>
          <label className="inline-flex items-center gap-2 text-xs dark:text-slate-300 text-slate-700 cursor-pointer">
            <input
              type="checkbox"
              checked={useSynthetic}
              onChange={(e) => setUseSynthetic(e.target.checked)}
              className="rounded text-violet-600"
            />
            Use synthetic offline test fixture (for offline testing)
          </label>
        </form>

        {response && (
          <div className="p-4 rounded-xl border dark:bg-[#0B0F26] dark:border-[#262E58] bg-slate-50 border-slate-200 text-xs space-y-2">
            <p className="font-semibold text-sm">{response.message}</p>
            <p className="dark:text-slate-400 text-slate-500">Mode: {response.mode}</p>
          </div>
        )}
      </div>

      <div className="dw-card p-6">
        <h2 className="font-bold text-base mb-4">Exposure History</h2>
        {history.length === 0 ? (
          <p className="text-sm dark:text-slate-400 text-slate-500">No exposure records stored yet.</p>
        ) : (
          <div className="space-y-3">
            {history.map((r) => (
              <div key={r.id} className="p-4 rounded-xl border dark:border-[#262E58] dark:bg-[#0B0F26] border-slate-200 bg-slate-50 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                <div>
                  <p className="font-bold text-sm">{r.breach_name}</p>
                  <p className="dark:text-slate-400 text-slate-600">
                    Target: {r.query_value} &bull; Source: {r.source} &bull; Date: {r.breach_date || 'N/A'}
                  </p>
                </div>
                <span className="px-2.5 py-1 rounded-full dark:bg-violet-500/15 dark:text-violet-300 bg-violet-100 text-violet-700 font-semibold self-start">
                  {r.is_synthetic ? 'Synthetic Fixture' : r.verification_status}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
