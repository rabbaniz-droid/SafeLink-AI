export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: { extend: {
    colors: { navy: { 950: "#060E1C", 900: "#0A1628", 800: "#0F2038", 700: "#1C3354", 600: "#2B4770" },
      teal: { DEFAULT: "#2DD4BF" }, azure: "#3B82F6", safe: "#34D399", warn: "#FBBF24", bad: "#F87171", unk: "#94A3B8" },
    fontFamily: { display: ["Sora", "system-ui", "sans-serif"], sans: ["IBM Plex Sans", "system-ui", "sans-serif"], mono: ["IBM Plex Mono", "ui-monospace", "monospace"] } } },
  plugins: [],
};
