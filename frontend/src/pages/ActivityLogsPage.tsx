import React, { useState } from 'react';
import { Activity, Upload } from 'lucide-react';
import { apiRequest } from '../services/api';

export const ActivityLogsPage: React.FC = () => {
  const [logText, setLogText] = useState('');
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const res = await apiRequest('/logs/analyze', {
        method: 'POST',
        body: JSON.stringify({ log_text: logText }),
      });
      setResult(res);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => setLogText(String(reader.result || ''));
    reader.readAsText(file);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold">Security Activity Monitoring</h1>
        <p className="text-sm dark:text-slate-400 text-slate-600 mt-0.5">
          Import authorized web server access logs to detect brute-force attempts, suspicious paths, and traffic spikes.
        </p>
      </div>

      {error && <div className="p-3 rounded-xl bg-rose-500/15 text-rose-400 text-sm">{error}</div>}

      <div className="dw-card p-6 space-y-4">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <span className="text-sm font-semibold">Import Nginx / Apache Access Logs</span>
          <label className="cursor-pointer inline-flex items-center gap-2 px-3 py-1.5 rounded-xl border dark:border-[#262E58] border-slate-300 text-xs font-medium">
            <Upload className="w-3.5 h-3.5" /> Upload .log / .txt
            <input type="file" accept=".log,.txt" onChange={handleFileUpload} className="hidden" />
          </label>
        </div>

        <form onSubmit={handleAnalyze} className="space-y-3">
          <textarea
            rows={7}
            required
            value={logText}
            onChange={(e) => setLogText(e.target.value)}
            placeholder='203.0.113.10 - - [10/Dec/2026:12:00:01 +0000] "POST /wp-login.php HTTP/1.1" 401 512'
            className="dw-input font-mono text-xs"
          />
          <button type="submit" className="dw-btn-primary">
            <Activity className="w-4 h-4" /> Analyze Access Logs
          </button>
        </form>
      </div>

      {result && (
        <div className="dw-card p-6 space-y-4">
          <h2 className="font-bold text-base">Log Analysis Summary</h2>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-xl dark:bg-[#0B0F26] bg-slate-50">
              <p className="text-lg font-bold">{result.parsed_requests}</p>
              <p className="dark:text-slate-400 text-slate-500">Parsed Requests</p>
            </div>
            <div className="p-3 rounded-xl dark:bg-[#0B0F26] bg-slate-50">
              <p className="text-lg font-bold">{result.unique_ips}</p>
              <p className="dark:text-slate-400 text-slate-500">Unique Source IPs</p>
            </div>
            <div className="p-3 rounded-xl dark:bg-[#0B0F26] bg-slate-50">
              <p className="text-lg font-bold">{result.suspicious_requests.length}</p>
              <p className="dark:text-slate-400 text-slate-500">Suspicious Requests</p>
            </div>
            <div className="p-3 rounded-xl dark:bg-[#0B0F26] bg-slate-50">
              <p className="text-lg font-bold text-rose-400">{result.alerts_generated.length}</p>
              <p className="dark:text-slate-400 text-slate-500">Alerts Generated</p>
            </div>
          </div>
          {result.alerts_generated.length > 0 && (
            <p className="text-xs dark:text-slate-400 text-slate-500">
              Alerts have been saved to your Monitoring &amp; Alerts feed. DarkWatch provides detection and alerting only (no automated blocking claimed).
            </p>
          )}
        </div>
      )}
    </div>
  );
};
