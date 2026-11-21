/// <reference types="vitest/config" />
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), tailwindcss()],

  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: ['./src/test/setup.ts'],
  },

  server: {
    port: 5173,
    proxy: {
      // Proxy all /api requests to the FastAPI backend during development.
      // The frontend never hard-codes the backend host — it always uses /api/...
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
        // No rewrite — FastAPI routes are mounted at /api/v1/...
      },
    },
  },
})
