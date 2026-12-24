/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          'Inter',
          'PingFang SC',
          'Microsoft YaHei',
          'system-ui',
          '-apple-system',
          'sans-serif',
        ],
        mono: [
          'JetBrains Mono',
          'Fira Code',
          'Cascadia Code',
          'ui-monospace',
          'SFMono-Regular',
          'Menlo',
          'Consolas',
          'monospace',
        ],
      },
      colors: {
        surface: {
          950: '#070b14',
          900: '#0b1120',
          850: '#10182b',
          800: '#152038',
          700: '#1e2c4a',
        },
      },
      boxShadow: {
        glow: '0 0 24px -6px rgba(56, 189, 248, 0.25)',
      },
    },
  },
  plugins: [],
};
