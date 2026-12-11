import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download } from 'lucide-react';
import { apiRequest, downloadWithAuth } from '../services/api';

export const ReportsPage: React.FC = () => {
  const [data, setData] = useState<{ scans: any[]; exposures: any[]; correlations: any[] } | null>(null);

  useEffect(() => {
    apiRequest<{ scans: any[]; exposures: any[]; correlations: any[] }>('/reports/overview')
      .then(setData)
      .catch(() => {});
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Reports &amp; Exports</h1>
          <p className="text-sm dark:text-slate-400 text-slate-600 mt-0.5">
            Download security assessment histories, exposure records, and correlated findings.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => downloadWithAuth('/reports/export?format=csv', 'darkwatch-report.csv')}
            className="px-4 py-2 rounded-xl text-xs font-semibold border dark:border-[#262E58] border-slate-300 inline-flex items-center gap-1.5"
          >
            <Download className="w-3.5 h-3.5" /> Export All CSV
          </button>
          <button
            type="button"
            onClick={() => downloadWithAuth('/reports/export?format=json', 'darkwatch-report.json')}
            className="dw-btn-primary py-2 text-xs"
          >
            <Download className="w-3.5 h-3.5" /> Export All JSON
          </button>
        </div>
      </div>

      <div className="dw-card p-6">
        <h2 className="font-bold text-base mb-4">Security Assessment History</h2>
        {!data || data.scans.length === 0 ? (
          <p className="text-sm dark:text-slate-400 text-slate-500">No completed assessments yet.</p>
        ) : (
          <div className="divide-y dark:divide-[#262E58] divide-slate-200 text-xs">
            {data.scans.map((s) => (
              <div key={s.id} className="py-3 flex items-center justify-between">
                <div>
                  <p className="font-semibold text-sm">{s.domain}</p>
                  <p className="dark:text-slate-400 text-slate-500">{new Date(s.started_at).toLocaleString()}</p>
                </div>
                <div className="flex items-center gap-3">
                  <span className="font-bold">{s.security_score ?? '—'}%</span>
                  <Link to={`/scans/${s.id}`} className="text-violet-500 font-semibold hover:underline">
                    Open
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
