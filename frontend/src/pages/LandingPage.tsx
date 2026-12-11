import React from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  CheckCircle2,
  Radar,
  ScanLine,
  SearchCheck,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { BrandLogo, HeroShieldIllustration } from '../components/BrandLogo';
import { ThemeToggle } from '../components/ThemeToggle';

const featureCards = [
  { icon: ScanLine, title: 'Website Scan', desc: 'Authorized TLS, headers, DNS & misconfig checks' },
  { icon: ShieldAlert, title: 'Threat Intelligence', desc: 'URLhaus, ThreatFox, Feodo & CISA KEV feeds' },
  { icon: SearchCheck, title: 'Exposure Check', desc: 'Breach & domain exposure investigation' },
  { icon: Radar, title: 'Monitoring', desc: 'Continuous 24/7 reassessment & alerts' },
  { icon: Wrench, title: 'Fix Guidance', desc: 'Actionable step-by-step remediation' },
];

export const LandingPage: React.FC = () => {
  return (
    <div className="min-h-screen dark:bg-[#080B1A] bg-[#F7F8FC] dark:text-white text-slate-900">
      {/* Top Navbar */}
      <header className="sticky top-0 z-30 border-b backdrop-blur-md dark:bg-[#080B1A]/85 dark:border-[#1E2547] bg-white/85 border-slate-200">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
          <Link to="/">
            <BrandLogo size="md" />
          </Link>

          <nav className="hidden md:flex items-center gap-8 text-sm font-medium dark:text-slate-300 text-slate-600">
            <a href="#home" className="hover:text-violet-500 transition-colors">Home</a>
            <a href="#features" className="hover:text-violet-500 transition-colors">Features</a>
            <a href="#how-it-works" className="hover:text-violet-500 transition-colors">How It Works</a>
          </nav>

          <div className="flex items-center gap-3">
            <ThemeToggle />
            <Link
              to="/login"
              className="px-4 py-2 rounded-xl text-sm font-medium border dark:border-[#262E58] dark:text-slate-200 dark:hover:bg-white/5 border-slate-300 text-slate-700 hover:bg-slate-100"
            >
              Login
            </Link>
            <Link to="/signup" className="dw-btn-primary">
              Get Started
            </Link>
          </div>
        </div>
      </header>

      {/* Hero Section */}
      <section id="home" className="relative overflow-hidden py-16 sm:py-24">
        <div
          className="absolute -top-40 right-0 w-[600px] h-[600px] rounded-full blur-3xl opacity-25 pointer-events-none"
          style={{ background: 'radial-gradient(circle, #7C3AED 0%, transparent 70%)' }}
        />
        <div className="max-w-7xl mx-auto px-4 sm:px-6 grid lg:grid-cols-2 gap-12 items-center">
          <div>
            <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-semibold border dark:bg-violet-500/10 dark:border-violet-500/30 dark:text-violet-300 bg-violet-100 border-violet-200 text-violet-700 mb-6">
              <ShieldCheck className="w-3.5 h-3.5" />
              Scan. Monitor. Protect.
            </span>
            <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight leading-[1.1] mb-6">
              Protect Your Website From Real{' '}
              <span className="bg-gradient-to-r from-violet-400 via-purple-400 to-indigo-400 bg-clip-text text-transparent">
                Cyber Threats
              </span>
            </h1>
            <p className="text-base sm:text-lg dark:text-slate-300 text-slate-600 mb-8 max-w-xl leading-relaxed">
              Scan, monitor, and secure your website with threat intelligence, vulnerability detection, and
              actionable fixes — all at an affordable cost built for individuals and small businesses.
            </p>
            <div className="flex flex-wrap items-center gap-4">
              <Link to="/login" className="dw-btn-primary px-6 py-3 text-base">
                Sign In to Console
                <ArrowRight className="w-4 h-4" />
              </Link>
            </div>
          </div>

          <HeroShieldIllustration />
        </div>

        {/* 5 Feature Strip matching screenshot */}
        <div id="features" className="max-w-7xl mx-auto px-4 sm:px-6 mt-16">
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-4">
            {featureCards.map((fc) => {
              const Icon = fc.icon;
              return (
                <div key={fc.title} className="dw-card p-5 text-center hover:-translate-y-0.5 transition-transform">
                  <div className="w-10 h-10 rounded-xl mx-auto mb-3 flex items-center justify-center dark:bg-violet-500/15 bg-violet-100 text-violet-500">
                    <Icon className="w-5 h-5" />
                  </div>
                  <h3 className="font-semibold text-sm mb-1">{fc.title}</h3>
                  <p className="text-xs dark:text-slate-400 text-slate-600">{fc.desc}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* How It Works */}
      <section id="how-it-works" className="py-16 border-t dark:border-[#1E2547] border-slate-200">
        <div className="max-w-7xl mx-auto px-4 sm:px-6">
          <div className="text-center max-w-2xl mx-auto mb-12">
            <h2 className="text-3xl font-bold mb-3">How DarkWatch Works</h2>
            <p className="dark:text-slate-400 text-slate-600">
              Authorized, non-intrusive security assessments in three simple steps.
            </p>
          </div>
          <div className="grid md:grid-cols-3 gap-6">
            {[
              { step: '01', title: 'Add Target Domain', desc: 'Enter any public website domain you want to assess with built-in SSRF protection.' },
              { step: '02', title: 'Run Safe Security Checks', desc: 'Inspect TLS certificates, security headers, DNS records, CT subdomains, and threat feeds.' },
              { step: '03', title: 'Remediate & Monitor', desc: 'Follow step-by-step configuration fixes, export reports, and enable continuous monitoring.' },
            ].map((item) => (
              <div key={item.step} className="dw-card p-6">
                <span className="text-xs font-bold text-violet-500 tracking-wider">STEP {item.step}</span>
                <h3 className="text-lg font-bold mt-2 mb-2">{item.title}</h3>
                <p className="text-sm dark:text-slate-400 text-slate-600 leading-relaxed">{item.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t dark:border-[#1E2547] border-slate-200 py-8">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 flex flex-col sm:flex-row items-center justify-between gap-4 text-sm dark:text-slate-400 text-slate-600">
          <BrandLogo size="sm" />
          <span>&copy; {new Date().getFullYear()} DarkWatch</span>
        </div>
      </footer>
    </div>
  );
};
