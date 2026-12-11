import React from 'react';

export const BrandLogo: React.FC<{ size?: 'sm' | 'md' | 'lg' }> = ({ size = 'md' }) => {
  const iconSize = size === 'sm' ? 'w-7 h-7' : size === 'lg' ? 'w-10 h-10' : 'w-8 h-8';
  const textSize = size === 'sm' ? 'text-lg' : size === 'lg' ? 'text-2xl' : 'text-xl';

  return (
    <div className="inline-flex items-center gap-2.5 select-none">
      <svg className={iconSize} viewBox="0 0 40 40" fill="none" xmlns="http://www.w3.org/2000/svg">
        <defs>
          <linearGradient id="dwShieldGrad" x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
            <stop stopColor="#A78BFA" />
            <stop offset="1" stopColor="#6D28D9" />
          </linearGradient>
        </defs>
        <path
          d="M20 3L7 8.5V18.2C7 26.8 12.55 34.6 20 37C27.45 34.6 33 26.8 33 18.2V8.5L20 3Z"
          fill="url(#dwShieldGrad)"
          fillOpacity="0.22"
          stroke="url(#dwShieldGrad)"
          strokeWidth="2.4"
          strokeLinejoin="round"
        />
        <rect x="15.5" y="17.5" width="9" height="7.5" rx="2" fill="url(#dwShieldGrad)" />
        <path
          d="M17.2 17.5V15C17.2 13.45 18.45 12.2 20 12.2C21.55 12.2 22.8 13.45 22.8 15V17.5"
          stroke="#C4B5FD"
          strokeWidth="2"
          strokeLinecap="round"
        />
        <circle cx="20" cy="21.2" r="1.1" fill="#0B0F26" />
      </svg>
      <span className={`${textSize} font-bold tracking-tight dark:text-white text-slate-900`}>
        Dark<span className="text-violet-500">Watch</span>
      </span>
    </div>
  );
};

export const HeroShieldIllustration: React.FC = () => (
  <div className="relative flex items-center justify-center w-full max-w-[400px] aspect-square mx-auto">
    <div
      className="absolute inset-4 rounded-full blur-3xl opacity-55 pointer-events-none"
      style={{
        background: 'radial-gradient(circle, rgba(139,92,246,0.55) 0%, rgba(109,40,217,0.18) 55%, transparent 75%)',
      }}
    />
    <svg viewBox="0 0 320 320" className="relative w-full h-full drop-shadow-[0_20px_50px_rgba(124,58,237,0.45)]" fill="none">
      <defs>
        <linearGradient id="heroShieldOuter" x1="70" y1="36" x2="250" y2="280" gradientUnits="userSpaceOnUse">
          <stop stopColor="#C4B5FD" />
          <stop offset="0.5" stopColor="#7C3AED" />
          <stop offset="1" stopColor="#4C1D95" />
        </linearGradient>
        <linearGradient id="heroShieldInner" x1="90" y1="60" x2="230" y2="250" gradientUnits="userSpaceOnUse">
          <stop stopColor="#2E1065" stopOpacity="0.9" />
          <stop offset="1" stopColor="#0F172A" stopOpacity="0.95" />
        </linearGradient>
        <linearGradient id="heroLock" x1="130" y1="120" x2="190" y2="205" gradientUnits="userSpaceOnUse">
          <stop stopColor="#F5F3FF" />
          <stop offset="1" stopColor="#A78BFA" />
        </linearGradient>
      </defs>
      {/* Orbital rings */}
      <ellipse cx="160" cy="245" rx="115" ry="26" stroke="#8B5CF6" strokeOpacity="0.35" strokeWidth="1.5" />
      <ellipse cx="160" cy="245" rx="82" ry="17" stroke="#A78BFA" strokeOpacity="0.5" strokeWidth="1.5" strokeDasharray="6 6" />
      {/* Shield */}
      <path
        d="M160 36L68 74V146C68 208 107 262 160 280C213 262 252 208 252 146V74L160 36Z"
        fill="url(#heroShieldOuter)"
      />
      <path
        d="M160 52L82 84V145C82 199 116 246 160 262C204 246 238 199 238 145V84L160 52Z"
        fill="url(#heroShieldInner)"
        stroke="#DDD6FE"
        strokeOpacity="0.4"
        strokeWidth="2"
      />
      {/* Padlock */}
      <path
        d="M136 144V126C136 112.7 146.7 102 160 102C173.3 102 184 112.7 184 126V144"
        stroke="#DDD6FE"
        strokeWidth="10"
        strokeLinecap="round"
      />
      <rect x="122" y="140" width="76" height="62" rx="14" fill="url(#heroLock)" />
      <circle cx="160" cy="167" r="7" fill="#4C1D95" />
      <path d="M157 170H163L164.5 184H155.5L157 170Z" fill="#4C1D95" />
    </svg>
  </div>
);
