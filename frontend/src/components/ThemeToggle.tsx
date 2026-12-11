import React from 'react';
import { Moon, Sun } from 'lucide-react';
import { useTheme } from '../context/ThemeContext';

export const ThemeToggle: React.FC = () => {
  const { theme, setTheme } = useTheme();

  return (
    <div className="inline-flex items-center rounded-full p-1 border dark:bg-[#0D1128] dark:border-[#262E58] bg-slate-100 border-slate-200">
      <button
        type="button"
        onClick={() => setTheme('dark')}
        className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium transition-all ${
          theme === 'dark'
            ? 'bg-violet-600 text-white shadow-sm'
            : 'text-slate-600 hover:text-slate-900'
        }`}
      >
        <Moon className="w-3.5 h-3.5" />
        Dark
      </button>
      <button
        type="button"
        onClick={() => setTheme('light')}
        className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium transition-all ${
          theme === 'light'
            ? 'bg-violet-600 text-white shadow-sm'
            : 'text-slate-400 hover:text-white'
        }`}
      >
        <Sun className="w-3.5 h-3.5" />
        Light
      </button>
    </div>
  );
};
