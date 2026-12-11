import React, { useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { ArrowLeft, Check, Copy, Download, Eye, EyeOff, KeyRound, Lock, Mail, User } from 'lucide-react';
import { BrandLogo, HeroShieldIllustration } from '../components/BrandLogo';
import { ThemeToggle } from '../components/ThemeToggle';
import { useAuth } from '../context/AuthContext';

export const SignupPage: React.FC = () => {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [acceptedTerms, setAcceptedTerms] = useState(false);
  const [showPw, setShowPw] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [recoveryKeys, setRecoveryKeys] = useState<string[] | null>(null);
  const [copied, setCopied] = useState(false);

  const strength = useMemo(() => {
    let score = 0;
    if (password.length >= 8) score++;
    if (/[A-Z]/.test(password)) score++;
    if (/[a-z]/.test(password)) score++;
    if (/[0-9]/.test(password)) score++;
    if (/[^A-Za-z0-9]/.test(password)) score++;
    return score;
  }, [password]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (password.length < 8 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) {
      setError('Password must be at least 8 characters and include an uppercase letter, lowercase letter, and number.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    if (!acceptedTerms) {
      setError('You must agree to the Terms of Service and Privacy Policy.');
      return;
    }
    setLoading(true);
    try {
      const keys = await register({
        full_name: fullName,
        email,
        password,
        confirm_password: confirmPassword,
        accepted_terms: acceptedTerms,
      });
      if (keys && keys.length > 0) {
        setRecoveryKeys(keys);
      } else {
        navigate('/dashboard');
      }
    } catch (err: any) {
      setError(err.message || 'Sign up failed');
    } finally {
      setLoading(false);
    }
  };

  const handleCopyKeys = async () => {
    if (!recoveryKeys) return;
    await navigator.clipboard.writeText(recoveryKeys.join('\n'));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  const handleDownloadKeys = () => {
    if (!recoveryKeys) return;
    const content = [
      'DarkWatch Account Recovery Keys',
      `Account: ${email}`,
      'Keep these 10 one-time recovery keys in a safe place. Each key can reset your password once.',
      '',
      ...recoveryKeys.map((k, idx) => `${idx + 1}. ${k}`),
    ].join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'darkwatch-recovery-keys.txt';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="min-h-screen grid lg:grid-cols-2 dark:bg-[#080B1A] bg-[#F4F5FA]">
      <div className="hidden lg:flex flex-col justify-between p-10 bg-gradient-to-br dark:from-[#0C1026] dark:to-[#13193B] from-violet-100 to-indigo-50 border-r dark:border-[#1E2547] border-slate-200">
        <Link to="/" className="inline-flex items-center gap-2 text-xs font-medium dark:text-slate-300 text-slate-700 hover:text-violet-500">
          <ArrowLeft className="w-4 h-4" /> Back to Home
        </Link>
        <HeroShieldIllustration />
        <p className="text-sm dark:text-slate-400 text-slate-600">
          Start securing your digital assets with website scans and public threat intelligence.
        </p>
      </div>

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
          {recoveryKeys ? (
            <div className="space-y-5">
              <div className="text-center">
                <div className="w-12 h-12 rounded-2xl mx-auto mb-3 flex items-center justify-center bg-violet-500/15 text-violet-500">
                  <KeyRound className="w-6 h-6" />
                </div>
                <h1 className="text-xl font-bold dark:text-white text-slate-900">Save Your 10 Recovery Keys</h1>
                <p className="text-xs dark:text-slate-400 text-slate-600 mt-1">
                  If you ever forget your password, use any one of these keys to reset it. Each key works once.
                </p>
              </div>

              <div className="grid grid-cols-2 gap-2 p-3.5 rounded-xl border dark:bg-[#0B0F26] dark:border-[#262E58] bg-slate-50 border-slate-200">
                {recoveryKeys.map((key) => (
                  <div
                    key={key}
                    className="font-mono text-xs font-semibold text-center py-1.5 px-2 rounded-lg dark:bg-white/5 bg-white border dark:border-[#262E58] border-slate-200"
                  >
                    {key}
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-2 gap-3">
                <button
                  type="button"
                  onClick={handleCopyKeys}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl border text-xs font-semibold dark:border-[#262E58] border-slate-300"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied ? 'Copied!' : 'Copy All'}
                </button>
                <button
                  type="button"
                  onClick={handleDownloadKeys}
                  className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl border text-xs font-semibold dark:border-[#262E58] border-slate-300"
                >
                  <Download className="w-3.5 h-3.5" /> Download .txt
                </button>
              </div>

              <button
                type="button"
                onClick={() => navigate('/dashboard')}
                className="dw-btn-primary w-full py-2.5"
              >
                I&apos;ve Saved My Keys — Continue
              </button>
            </div>
          ) : (
            <>
              <div className="text-center mb-6">
                <div className="flex justify-center mb-4">
                  <BrandLogo size="md" />
                </div>
                <h1 className="text-2xl font-bold dark:text-white text-slate-900">Create Your Account</h1>
                <p className="text-sm dark:text-slate-400 text-slate-600 mt-1">Start securing your digital assets today</p>
              </div>

              {error && (
                <div className="mb-4 p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-400 text-sm">
                  {error}
                </div>
              )}

              <form onSubmit={handleSubmit} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium dark:text-slate-300 text-slate-700 mb-1">Full name</label>
                  <div className="relative">
                    <User className="w-4 h-4 absolute left-3.5 top-3 dark:text-slate-400 text-slate-500 pointer-events-none" />
                    <input
                      type="text"
                      required
                      value={fullName}
                      onChange={(e) => setFullName(e.target.value)}
                      placeholder="Alex Rivera"
                      className="dw-input pl-10"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium dark:text-slate-300 text-slate-700 mb-1">Email address</label>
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
                  <label className="block text-xs font-medium dark:text-slate-300 text-slate-700 mb-1">Password</label>
                  <div className="relative">
                    <Lock className="w-4 h-4 absolute left-3.5 top-3 dark:text-slate-400 text-slate-500 pointer-events-none" />
                    <input
                      type={showPw ? 'text' : 'password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Min 8 chars, upper, lower, digit"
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
                  {password && (
                    <div className="mt-1.5 flex items-center gap-1.5">
                      {[1, 2, 3, 4].map((lvl) => (
                        <div
                          key={lvl}
                          className={`h-1 flex-1 rounded-full ${
                            strength >= lvl
                              ? strength >= 4
                                ? 'bg-emerald-500'
                                : strength >= 3
                                ? 'bg-amber-500'
                                : 'bg-rose-500'
                              : 'dark:bg-slate-800 bg-slate-200'
                          }`}
                        />
                      ))}
                    </div>
                  )}
                </div>

                <div>
                  <label className="block text-xs font-medium dark:text-slate-300 text-slate-700 mb-1">Confirm password</label>
                  <div className="relative">
                    <Lock className="w-4 h-4 absolute left-3.5 top-3 dark:text-slate-400 text-slate-500 pointer-events-none" />
                    <input
                      type={showPw ? 'text' : 'password'}
                      required
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Confirm password"
                      className="dw-input pl-10"
                    />
                  </div>
                </div>

                <label className="flex items-center gap-2 text-xs dark:text-slate-300 text-slate-700 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={acceptedTerms}
                    onChange={(e) => setAcceptedTerms(e.target.checked)}
                    className="rounded border-slate-400 text-violet-600 focus:ring-violet-500"
                  />
                  I agree to the <span className="text-violet-500">Terms of Service</span> and{' '}
                  <span className="text-violet-500">Privacy Policy</span>
                </label>

                <button type="submit" disabled={loading} className="dw-btn-primary w-full py-2.5">
                  {loading ? 'Creating Account...' : 'Sign Up'}
                </button>
              </form>

              <p className="text-center text-xs dark:text-slate-400 text-slate-600 mt-6">
                Already have an account?{' '}
                <Link to="/login" className="text-violet-500 font-semibold hover:underline">
                  Log in
                </Link>
              </p>
            </>
          )}
        </div>
      </div>
    </div>
  );
};
