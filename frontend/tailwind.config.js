/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
      },
      colors: {
        dw: {
          bg: '#080B1A',
          surface: '#111633',
          card: '#141A3B',
          border: '#262E58',
          purple: '#7C3AED',
          violet: '#8B5CF6',
          indigo: '#6366F1',
        },
      },
    },
  },
  plugins: [],
}
