import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Globe,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../services/api';

interface DashboardData {
  metrics: {
    total_websites: number;
    verified_websites: number;
    completed_scans: number;
    open_findings: number;
    critical_high_findings: number;
    active_threats: number;
    avg_security_score: number | null;
  };
  trends: Array<{ date: string; score: number; domain: string }>;
  recent_activity: Array<{ id: string; type: string; title: string; status: string; timestamp: string }>;
  recent_alerts: Array<{ id: number; severity: string; title: string; message: string; created_at: string }>;
  websites: Array<{ id: number; domain: string; is_verified: boolean; last_score: number | null; last_status: string | null }>;
}

export const DashboardPage: React.FC = () => {
  const { user } = useAuth();
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiRequest<DashboardData>('/dashboard')
      .then(setData)
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return <div className="py-12 text-center text-sm dark:text-slate-400 text-slate-500">Loading security overview...</div>;
  }

  const m = data?.metrics;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold dark:text-white text-slate-900">Dashboard</h1>
          <p className="text-sm dark:text-slate-400 text-slate-600 mt-0.5">
            Welcome back, <span className="font-semibold dark:text-slate-200 text-slate-800">{user?.full_name}</span> — Here&apos;s your security overview
          </p>
        </div>
        <Link to="/scanner" className="dw-btn-primary">
          Scan Website <ArrowRight className="w-4 h-4" />
        </Link>
      </div>

      {/* 4 KPI Cards matching screenshot */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="dw-card p-5 flex items-center gap-4">
          <div className="w-11 h-11 rounded-xl flex items-center justify-center bg-violet-500/15 text-violet-500">
            <Globe className="w-5 h-5" />
          </div>
          <div>
            <p className="text-2xl font-bold">{m?.total_websites ?? 0}</p>
            <p className="text-xs dark:text-slate-400 text-slate-600">Websites Monitored</p>
          </div>
        </div>

        <div className="dw-card p-5 flex items-center gap-4">
          <div className="w-11 h-11 rounded-xl flex items-center justify-center bg-rose-500/15 text-rose-500">
            <AlertTriangle className="w-5 h-5" />
          </div>
          <div>
            <p className="text-2xl font-bold">{m?.active_threats ?? 0}</p>
            <p className="text-xs dark:text-slate-400 text-slate-600">Active Threats</p>
          </div>
        </div>

        <div className="dw-card p-5 flex items-center gap-4">
          <div className="w-11 h-11 rounded-xl flex items-center justify-center bg-amber-500/15 text-amber-500">
            <ShieldAlert className="w-5 h-5" />
          </div>
          <div>
            <p className="text-2xl font-bold">{m?.open_findings ?? 0}</p>
            <p className="text-xs dark:text-slate-400 text-slate-600">
              Open Findings ({m?.critical_high_findings ?? 0} Crit/High)
            </p>
          </div>
        </div>

        <div className="dw-card p-5 flex items-center gap-4">
          <div className="w-11 h-11 rounded-xl flex items-center justify-center bg-emerald-500/15 text-emerald-500">
            <TrendingUp className="w-5 h-5" />
          </div>
          <div>
            <p className="text-2xl font-bold">
              {m?.avg_security_score !== null && m?.avg_security_score !== undefined ? `${m.avg_security_score}%` : '—'}
            </p>
            <p className="text-xs dark:text-slate-400 text-slate-600">Avg. Security Score</p>
          </div>
        </div>
      </div>

      {/* Empty state if no scans performed yet */}
      {(!m || m.completed_scans === 0) && (
        <div className="dw-card p-8 text-center">
          <ShieldCheck className="w-12 h-12 mx-auto text-violet-500 mb-3" />
          <h2 className="text-lg font-bold mb-1">No Security Assessments Completed Yet</h2>
          <p className="text-sm dark:text-slate-400 text-slate-600 max-w-md mx-auto mb-5">
            Register your website, verify ownership via DNS TXT or HTML file, and run your first real security scan to populate your security score and findings.
          </p>
          <Link to="/scanner" className="dw-btn-primary">
            Add &amp; Verify Your First Website
          </Link>
        </div>
      )}

      {/* Charts + Recent Activity */}
      <div className="grid lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 dw-card p-6">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-bold text-base">Security Overview</h2>
            <span className="text-xs dark:text-slate-400 text-slate-500">
              {m?.completed_scans ?? 0} completed scan(s)
            </span>
          </div>
          {data?.trends && data.trends.length > 0 ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.trends}>
                  <defs>
                    <linearGradient id="scoreFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#8B5CF6" stopOpacity={0.45} />
                      <stop offset="95%" stopColor="#8B5CF6" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.15)" />
                  <XAxis dataKey="date" stroke="#94a3b8" fontSize={12} />
                  <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={12} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#111633',
                      border: '1px solid #262E58',
                      borderRadius: '12px',
                      color: '#f8fafc',
                    }}
                  />
                  <Area type="monotone" dataKey="score" stroke="#8B5CF6" strokeWidth={2.5} fill="url(#scoreFill)" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-52 flex items-center justify-center text-sm dark:text-slate-500 text-slate-400 border border-dashed dark:border-[#262E58] border-slate-200 rounded-xl">
              Trend chart will appear after your first completed scan.
            </div>
          )}
        </div>

        <div className="dw-card p-6">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-bold text-base">Recent Activity</h2>
            <Link to="/reports" className="text-xs text-violet-500 hover:underline">View All</Link>
          </div>
          {data?.recent_activity && data.recent_activity.length > 0 ? (
            <div className="space-y-3">
              {data.recent_activity.map((act) => (
                <div key={act.id} className="flex items-start gap-3 p-2.5 rounded-xl dark:bg-white/[0.03] bg-slate-50">
                  <CheckCircle2 className="w-4 h-4 text-violet-500 mt-0.5 shrink-0" />
                  <div className="min-w-0 flex-1">
                    <p className="text-xs font-medium truncate">{act.title}</p>
                    <p className="text-[11px] dark:text-slate-400 text-slate-500 mt-0.5">
                      {act.status} &bull; {act.timestamp ? new Date(act.timestamp).toLocaleString() : ''}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-sm dark:text-slate-500 text-slate-400">No recent security events recorded.</p>
          )}
        </div>
      </div>
    </div>
  );
};
