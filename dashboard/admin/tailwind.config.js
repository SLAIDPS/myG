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
      },
      borderRadius: {
        sm: "6px",
        md: "10px",
        lg: "16px"
      },
      boxShadow: {
        card: "0 2px 8px rgba(0,0,0,0.3)",
        elevated: "0 4px 16px rgba(0,0,0,0.4)",
        modal: "0 8px 32px rgba(0,0,0,0.5)"
      }
    }
  },
  plugins: []
};
