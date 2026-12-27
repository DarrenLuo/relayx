import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:18083',
      '/healthz': 'http://127.0.0.1:18083',
      '/readyz': 'http://127.0.0.1:18083',
      '/metrics': 'http://127.0.0.1:18083',
    },
  },
  build: {
    outDir: '../crates/relayx-mgmt/src/dashboard/dist',
    emptyOutDir: true,
    cssCodeSplit: false,
    chunkSizeWarningLimit: 1200,
    sourcemap: false,
    rollupOptions: {
      output: {
        inlineDynamicImports: true,
        entryFileNames: 'assets/app.js',
        chunkFileNames: 'assets/app.js',
        assetFileNames: (assetInfo) => {
          const isCss =
            assetInfo.names?.some((n) => n.endsWith('.css')) ||
            Boolean(assetInfo.name?.endsWith('.css'));
          return isCss ? 'assets/app.css' : 'assets/[name][extname]';
        },
      },
    },
  },
});
