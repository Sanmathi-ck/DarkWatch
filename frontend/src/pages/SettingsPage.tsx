import React, { useEffect, useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { apiRequest } from '../services/api';

export const SettingsPage: React.FC = () => {
  const { user, refreshUser } = useAuth();
  const { theme, setTheme } = useTheme();
  const [tab, setTab] = useState<'account' | 'notifications' | 'scanning' | 'integrations'>('account');
  const [fullName, setFullName] = useState(user?.full_name || '');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [emailAlerts, setEmailAlerts] = useState(true);
  const [weeklyDigest, setWeeklyDigest] = useState(true);
  const [intervalHours, setIntervalHours] = useState(24);
  const [integrations, setIntegrations] = useState<any>(null);
  const [msg, setMsg] = useState('');
  const [err, setErr] = useState('');

  useEffect(() => {
    apiRequest<{ preferences: any; integrations: any }>('/settings')
      .then((res) => {
        setEmailAlerts(res.preferences.email_alerts);
        setWeeklyDigest(res.preferences.weekly_digest);
        setIntervalHours(res.preferences.default_monitoring_interval_hours);
        setIntegrations(res.integrations);
      })
      .catch(() => {});
  }, []);

  const saveAccount = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg('');
    setErr('');
    try {
      await apiRequest('/auth/profile', {
        method: 'PATCH',
        body: JSON.stringify({ full_name: fullName }),
      });
      if (currentPassword && newPassword) {
        await apiRequest('/auth/change-password', {
          method: 'POST',
          body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
        });
        setCurrentPassword('');
        setNewPassword('');
      }
      await refreshUser();
      setMsg('Account settings saved.');
    } catch (e: any) {
      setErr(e.message);
    }
  };

  const savePreferences = async () => {
    setMsg('');
    setErr('');
    try {
      await apiRequest('/settings', {
        method: 'PATCH',
        body: JSON.stringify({
          theme,
          email_alerts: emailAlerts,
          weekly_digest: weeklyDigest,
          default_monitoring_interval_hours: intervalHours,
        }),
      });
      setMsg('Preferences updated.');
    } catch (e: any) {
      setErr(e.message);
    }
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-2xl font-bold">Settings</h1>
        <p className="text-sm dark:text-slate-400 text-slate-600 mt-0.5">
          Manage your account, notifications, and scanning preferences.
        </p>
      </div>

      {msg && <div className="p-3 rounded-xl bg-emerald-500/15 text-emerald-400 text-xs font-medium">{msg}</div>}
      {err && <div className="p-3 rounded-xl bg-rose-500/15 text-rose-400 text-xs font-medium">{err}</div>}

      <div className="dw-card p-6 space-y-6">
        <div className="flex gap-6 border-b dark:border-[#262E58] border-slate-200 pb-3 text-sm font-medium">
          {(['account', 'notifications', 'scanning', 'integrations'] as const).map((t) => (
            <button
              key={t}
              type="button"
              onClick={() => setTab(t)}
              className={`capitalize pb-1 border-b-2 transition-colors ${
                tab === t
                  ? 'border-violet-500 text-violet-500 font-semibold'
                  : 'border-transparent dark:text-slate-400 text-slate-500'
              }`}
            >
              {t}
            </button>
          ))}
        </div>

        {tab === 'account' && (
          <form onSubmit={saveAccount} className="space-y-4">
            <div>
              <label className="block text-xs font-medium mb-1">Full Name</label>
              <input type="text" value={fullName} onChange={(e) => setFullName(e.target.value)} className="dw-input" />
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Email Address</label>
              <input type="email" disabled value={user?.email || ''} className="dw-input opacity-70" />
            </div>
            <div className="grid sm:grid-cols-2 gap-3 pt-2">
              <div>
                <label className="block text-xs font-medium mb-1">Current Password</label>
                <input
                  type="password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  placeholder="Optional"
                  className="dw-input"
                />
              </div>
              <div>
                <label className="block text-xs font-medium mb-1">New Password</label>
                <input
                  type="password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Update password"
                  className="dw-input"
                />
              </div>
            </div>
            <div className="flex justify-end">
              <button type="submit" className="dw-btn-primary">Save Changes</button>
            </div>
          </form>
        )}

        {tab === 'notifications' && (
          <div className="space-y-4 text-sm">
            <label className="flex items-center justify-between p-3 rounded-xl dark:bg-[#0B0F26] bg-slate-50">
              <span>Email alerts for critical/high findings</span>
              <input type="checkbox" checked={emailAlerts} onChange={(e) => setEmailAlerts(e.target.checked)} />
            </label>
            <label className="flex items-center justify-between p-3 rounded-xl dark:bg-[#0B0F26] bg-slate-50">
              <span>Weekly security digest</span>
              <input type="checkbox" checked={weeklyDigest} onChange={(e) => setWeeklyDigest(e.target.checked)} />
            </label>
            <button type="button" onClick={savePreferences} className="dw-btn-primary">Save Preferences</button>
          </div>
        )}

        {tab === 'scanning' && (
          <div className="space-y-4 text-sm">
            <div>
              <label className="block text-xs font-medium mb-1">Theme Preference</label>
              <select value={theme} onChange={(e) => setTheme(e.target.value as 'dark' | 'light')} className="dw-input">
                <option value="dark">Dark Theme</option>
                <option value="light">Light Theme</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium mb-1">Default Monitoring Interval (hours)</label>
              <input
                type="number"
                min={1}
                max={720}
                value={intervalHours}
                onChange={(e) => setIntervalHours(Number(e.target.value))}
                className="dw-input"
              />
            </div>
            <button type="button" onClick={savePreferences} className="dw-btn-primary">Save Preferences</button>
          </div>
        )}

        {tab === 'integrations' && (
          <div className="space-y-3 text-xs">
            <div className="p-3.5 rounded-xl dark:bg-[#0B0F26] bg-slate-50 flex justify-between">
              <span>Public Threat Intelligence Feeds</span>
              <span className="font-semibold text-emerald-500">
                {integrations?.public_feeds?.join(', ') || 'Active'}
              </span>
            </div>
            <div className="p-3.5 rounded-xl dark:bg-[#0B0F26] bg-slate-50 flex justify-between">
              <span>Have I Been Pwned API</span>
              <span className={integrations?.hibp_configured ? 'text-emerald-500 font-semibold' : 'text-amber-500 font-semibold'}>
                {integrations?.hibp_configured ? 'Configured' : 'Not Configured (.env HIBP_API_KEY)'}
              </span>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
