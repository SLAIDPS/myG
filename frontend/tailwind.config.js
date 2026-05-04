/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "monospace"],
      },
      colors: {
        "bg-deep": "#050d1a",
        "bg-panel": "#0a1628",
        "bg-card": "#0f1f38",
        "accent": "#22c55e",
        "danger": "#ef4444",
      },
    },
  },
  plugins: [],
};
