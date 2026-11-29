import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';

export default defineConfig({
  root: resolve(__dirname, 'src/popup'),
  base: './',
  plugins: [react()],
  build: {
    outDir: resolve(__dirname, 'dist/popup-tmp'),
    emptyOutDir: true,
    target: 'es2022',
    minify: false,
    rollupOptions: {
      input: resolve(__dirname, 'src/popup/index.html'),
    },
  },
});
