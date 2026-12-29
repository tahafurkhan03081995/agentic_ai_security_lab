/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        navy: '#0a0f1c',
        panel: '#111827',
        borderc: '#1f2937',
      },
    },
  },
  plugins: [],
};
