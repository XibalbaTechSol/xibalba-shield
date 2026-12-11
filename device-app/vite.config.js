import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { existsSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { homedir } from 'node:os'

function devLocalCockpitBridge() {
  return {
    name: 'dev-local-cockpit-bridge',
    apply: 'serve',
    transformIndexHtml(html) {
      const tokenPath = resolve(homedir(), '.shield/cockpit.token')
      let token = ''
      if (existsSync(tokenPath)) {
        try {
          token = readFileSync(tokenPath, 'utf8').trim()
        } catch {
          // Ignore read error
        }
      }
      const snippet = `<script>
        if (!window.__SHIELD_LOCAL_API__ && !window.__TAURI_INTERNALS__) {
          window.__SHIELD_LOCAL_API__ = { baseUrl: '', token: ${JSON.stringify(token)} };
        }
      </script>`
      return html.replace('</head>', `${snippet}\n</head>`)
    },
  }
}

// Tauri expects a fixed dev port (tauri.conf.json devUrl) and must not lose the Rust build output
// to Vite clearing the screen.
export default defineConfig({
  base: './',
  plugins: [react(), devLocalCockpitBridge()],
  clearScreen: false,
  server: {
    port: 5174,
    strictPort: true,
    proxy: {
      '/local': {
        target: 'http://127.0.0.1:8788',
        changeOrigin: false,
      },
    },
  },
})
