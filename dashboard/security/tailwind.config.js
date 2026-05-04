/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        base: "var(--c-base)",
        surface: "var(--c-surface)",
        elevated: "var(--c-elevated)",
        secondary: "var(--c-secondary)",
        accent: "var(--c-accent)",
        text: "var(--c-text)",
        critical: "var(--c-critical)",
        warning: "var(--c-warning)",
        success: "var(--c-success)",
        info: "var(--c-info)"
      },
      fontFamily: {
        sans: ["'Plus Jakarta Sans'", "sans-serif"],
        mono: ["'JetBrains Mono'", "monospace"]
      }
    }
  },
  plugins: []
};
