/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        void:      'var(--void)',
        surface:   'var(--surface)',
        panel:     'var(--panel)',
        'panel-hover': 'var(--panel-hover)',
        accent:    'var(--accent)',
        'accent-dim': 'var(--accent-dim)',
        'accent-lo': 'var(--accent-lo)',
        ok:        'var(--ok)',
        warn:      'var(--warn)',
        danger:    'var(--danger)',
        'text-1':  'var(--text-1)',
        'text-2':  'var(--text-2)',
        'text-3':  'var(--text-3)',
        border:    'var(--border)',
        'border-hi': 'var(--border-hi)',
      },
      fontFamily: {
        sans:    ['Outfit', 'system-ui', '-apple-system', 'sans-serif'],
        mono:    ['JetBrains Mono', 'Fira Code', 'ui-monospace', 'monospace'],
        display: ['Outfit', 'system-ui', 'sans-serif'],
      },
      borderRadius: {
        'xl': '12px',
        '2xl': '16px',
        '3xl': '20px',
      },
    },
  },
  plugins: [],
}
