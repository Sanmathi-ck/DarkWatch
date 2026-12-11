import React, { useEffect, useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowLeft,
  Bell,
  FileBarChart2,
  LayoutDashboard,
  LogOut,
  Menu,
  Radar,
  ScanLine,
  SearchCheck,
  Settings,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react';
import { BrandLogo } from '../components/BrandLogo';
import { ThemeToggle } from '../components/ThemeToggle';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../services/api';

const navItems = [
  { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/scanner', label: 'Scan Website', icon: ScanLine },
  { to: '/threat-intel', label: 'Threat Intelligence', icon: ShieldAlert },
  { to: '/exposure', label: 'Exposure Check', icon: SearchCheck },
  { to: '/monitoring', label: 'Monitoring', icon: Radar },
  { to: '/activity-logs', label: 'Activity Logs', icon: Activity },
  { to: '/reports', label: 'Reports', icon: FileBarChart2 },
  { to: '/settings', label: 'Settings', icon: Settings },
];

export const AppLayout: React.FC = () => {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [unreadAlerts, setUnreadAlerts] = useState(0);

  useEffect(() => {
    apiRequest<{ alerts: Array<{ is_read: boolean }> }>('/alerts')
      .then((res) => setUnreadAlerts(res.alerts.filter((a) => !a.is_read).length))
      .catch(() => {});
  }, []);

  const handleLogout = async () => {
    await logout();
    navigate('/login');
  };

  const initials = (user?.full_name || 'U')
    .split(' ')
    .map((p) => p[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  const SidebarContent = (
    <div className="flex flex-col h-full justify-between p-4">
      <div>
        <div className="px-2 py-2 mb-6 flex items-center justify-between">
          <Link to="/dashboard">
            <BrandLogo size="md" />
          </Link>
          <button
            type="button"
            onClick={() => setMobileOpen(false)}
            className="lg:hidden p-1.5 rounded-lg dark:text-slate-400 text-slate-600"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                onClick={() => setMobileOpen(false)}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all ${
                    isActive
                      ? 'bg-gradient-to-r from-violet-600/90 to-indigo-600/80 text-white shadow-md shadow-violet-600/20'
                      : 'dark:text-slate-300 dark:hover:bg-white/5 text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                  }`
                }
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex dark:bg-[#080B1A] bg-[#F4F5FA]">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 border-r dark:bg-[#0B0F24] dark:border-[#1E2547] bg-white border-slate-200">
        <div className="sticky top-0 h-screen overflow-y-auto">{SidebarContent}</div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/60" onClick={() => setMobileOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] h-full dark:bg-[#0B0F24] bg-white z-10">
            {SidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 h-16 px-4 sm:px-6 border-b backdrop-blur-md flex items-center justify-between dark:bg-[#080B1A]/85 dark:border-[#1E2547] bg-white/85 border-slate-200">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-xl border dark:border-[#262E58] dark:text-slate-300 border-slate-200 text-slate-700"
            >
              <Menu className="w-5 h-5" />
            </button>
            {location.pathname !== '/dashboard' && (
              <button
                type="button"
                onClick={() => (window.history.length > 1 ? navigate(-1) : navigate('/dashboard'))}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border text-xs font-medium dark:border-[#262E58] dark:text-slate-300 dark:hover:bg-white/5 border-slate-200 text-slate-700 hover:bg-slate-100"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                Back
              </button>
            )}
            <span className="hidden sm:inline text-xs font-medium px-2.5 py-1 rounded-full dark:bg-violet-500/15 dark:text-violet-300 bg-violet-100 text-violet-700">
              Scan. Monitor. Protect.
            </span>
          </div>

          <div className="flex items-center gap-3">
            <ThemeToggle />
            <Link
              to="/monitoring"
              className="relative p-2 rounded-xl border dark:border-[#262E58] dark:text-slate-300 dark:hover:bg-white/5 border-slate-200 text-slate-600 hover:bg-slate-100"
              title="Alerts"
            >
              <Bell className="w-4 h-4" />
              {unreadAlerts > 0 && (
                <span className="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-rose-500 text-white text-[10px] font-bold flex items-center justify-center">
                  {unreadAlerts > 9 ? '9+' : unreadAlerts}
                </span>
              )}
            </Link>
            <div className="flex items-center gap-2 pl-2 border-l dark:border-[#262E58] border-slate-200">
              <div className="w-8 h-8 rounded-full bg-gradient-to-br from-violet-500 to-indigo-600 text-white text-xs font-bold flex items-center justify-center">
                {initials}
              </div>
              <span className="hidden md:inline text-sm font-medium dark:text-slate-200 text-slate-800">
                {user?.full_name}
              </span>
              <button
                type="button"
                onClick={handleLogout}
                title="Log out"
                className="p-2 rounded-xl dark:text-slate-400 dark:hover:text-rose-400 text-slate-500 hover:text-rose-600 transition-colors"
              >
                <LogOut className="w-4 h-4" />
              </button>
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-7xl w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
