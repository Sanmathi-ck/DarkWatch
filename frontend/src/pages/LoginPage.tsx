import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowLeft, Eye, EyeOff, KeyRound, Lock, Mail } from 'lucide-react';
import { BrandLogo, HeroShieldIllustration } from '../components/BrandLogo';
import { ThemeToggle } from '../components/ThemeToggle';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../services/api';

export const LoginPage: React.FC = () => {
  const { login } = useAuth();
  const navigate = useNavigate();
  const rememberedEmail = localStorage.getItem('dw_remember_email') || '';
  const [email, setEmail] = useState(rememberedEmail);
  const [password, setPassword] = useState('');
  const [rememberMe, setRememberMe] = useState(Boolean(rememberedEmail));
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  // Recovery key reset state
  const [forgotMode, setForgotMode] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [resetMsg, setResetMsg] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await login(email, password, rememberMe);
      navigate('/dashboard');
    } catch (err: any) {
      setError(err.message || 'Login failed');
    } finally {
      setLoading(false);
    }
  };

  const handleRecoveryReset = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setResetMsg('');
    try {
      const res = await apiRequest<{ message: string }>('/auth/reset-with-recovery-key', {
        method: 'POST',
        body: JSON.stringify({
          email,
          recovery_key: recoveryKey,
          new_password: newPassword,
        }),
      });
      setResetMsg(res.message);
      setRecoveryKey('');
      setNewPassword('');
      setForgotMode(false);
    } catch (err: any) {
      setError(err.message);
    }
  };

  return (
    <div className="min-h-screen grid lg:grid-cols-2 dark:bg-[#080B1A] bg-[#F4F5FA]">
      {/* Left visual panel */}
      <div className="hidden lg:flex flex-col justify-between p-10 relative overflow-hidden bg-gradient-to-br dark:from-[#0C1026] dark:to-[#13193B] from-violet-100 to-indigo-50 border-r dark:border-[#1E2547] border-slate-200">
        <Link to="/" className="inline-flex items-center gap-2 text-xs font-medium dark:text-slate-300 text-slate-700 hover:text-violet-500">
          <ArrowLeft className="w-4 h-4" /> Back to Home
        </Link>
        <HeroShieldIllustration />
        <p className="text-sm dark:text-slate-400 text-slate-600">
          Website security assessments, threat intelligence correlation, and continuous monitoring.
        </p>
      </div>

      {/* Right form panel */}
      <div className="flex flex-col justify-center items-center p-6 sm:p-10 relative">
        <div className="absolute top-6 left-6 lg:hidden">
          <Link
            to="/"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl border text-xs font-medium dark:border-[#262E58] dark:text-slate-300 border-slate-300 text-slate-700"
          >
            <ArrowLeft className="w-3.5 h-3.5" /> Back
          </Link>
        </div>
        <div className="absolute top-6 right-6">
          <ThemeToggle />
        </div>

        <div className="w-full max-w-md dw-card p-8 mt-10 lg:mt-0">
          <div className="text-center mb-6">
            <div className="flex justify-center mb-4">
              <BrandLogo size="md" />
            </div>
            <h1 className="text-2xl font-bold dark:text-white text-slate-900">
              {forgotMode ? 'Recover Account' : 'Welcome Back'}
            </h1>
            <p className="text-sm dark:text-slate-400 text-slate-600 mt-1">
              {forgotMode ? 'Enter one of your 10 saved recovery keys' : 'Log in to your security console'}
            </p>
          </div>

          {error && (
            <div className="mb-4 p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-400 text-sm">
              {error}
            </div>
          )}
          {resetMsg && (
            <div className="mb-4 p-3 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 text-sm">
              {resetMsg}
            </div>
          )}

          {!forgotMode ? (
            <form onSubmit={handleSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium dark:text-slate-300 text-slate-700 mb-1.5">Email address</label>
                <div className="relative">
                  <Mail className="w-4 h-4 absolute left-3.5 top-3 dark:text-slate-400 text-slate-500 pointer-events-none" />
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    className="dw-input pl-10"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium dark:text-slate-300 text-slate-700 mb-1.5">Password</label>
                <div className="relative">
                  <Lock className="w-4 h-4 absolute left-3.5 top-3 dark:text-slate-400 text-slate-500 pointer-events-none" />
                  <input
                    type={showPw ? 'text' : 'password'}
                    required
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    className="dw-input pl-10 pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw(!showPw)}
                    className="absolute right-3 top-2.5 dark:text-slate-400 text-slate-500"
                  >
                    {showPw ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-between text-xs">
                <label className="flex items-center gap-2 dark:text-slate-300 text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rememberMe}
                    onChange={(e) => setRememberMe(e.target.checked)}
                    className="rounded border-slate-400 text-violet-600 focus:ring-violet-500"
                  />
                  Remember me
                </label>
                <button
                  type="button"
                  onClick={() => {
                    setError('');
                    setForgotMode(true);
                  }}
                  className="text-violet-500 hover:underline font-medium"
                >
                  Forgot password?
                </button>
              </div>

              <button type="submit" disabled={loading} className="dw-btn-primary w-full py-2.5">
                {loading ? 'Logging in...' : 'Log In'}
              </button>
            </form>
          ) : (
            <form onSubmit={handleRecoveryReset} className="space-y-4">
              <div>
                <label className="block text-xs font-medium dark:text-slate-300 text-slate-700 mb-1.5">Email address</label>
                <div className="relative">
                  <Mail className="w-4 h-4 absolute left-3.5 top-3 dark:text-slate-400 text-slate-500 pointer-events-none" />
                  <input
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    className="dw-input pl-10"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium dark:text-slate-300 text-slate-700 mb-1.5">Recovery Key</label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 absolute left-3.5 top-3 dark:text-slate-400 text-slate-500 pointer-events-none" />
                  <input
                    type="text"
                    required
                    value={recoveryKey}
                    onChange={(e) => setRecoveryKey(e.target.value)}
                    placeholder="DW-XXXX-XXXX"
                    className="dw-input pl-10 font-mono uppercase"
                  />
                </div>
              </div>
              <div>
                <label className="block text-xs font-medium dark:text-slate-300 text-slate-700 mb-1.5">New Password</label>
                <div className="relative">
                  <Lock className="w-4 h-4 absolute left-3.5 top-3 dark:text-slate-400 text-slate-500 pointer-events-none" />
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="New strong password (min 8 chars)"
                    className="dw-input pl-10"
                  />
                </div>
              </div>
              <button type="submit" className="dw-btn-primary w-full py-2.5">
                Reset Password
              </button>
              <button
                type="button"
                onClick={() => {
                  setError('');
                  setForgotMode(false);
                }}
                className="w-full text-center text-xs text-violet-500 hover:underline"
              >
                Back to Log In
              </button>
            </form>
          )}

          <p className="text-center text-xs dark:text-slate-400 text-slate-600 mt-6">
            Don&apos;t have an account?{' '}
            <Link to="/signup" className="text-violet-500 font-semibold hover:underline">
              Sign up
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
};
