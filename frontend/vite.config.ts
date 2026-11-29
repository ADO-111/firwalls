import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // Keep the browser's Host so the API's same-origin (CSRF) check passes.
    proxy: { "/api": { target: "http://localhost:8080", changeOrigin: false } },
  },
});
