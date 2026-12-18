import { defineConfig } from 'vite';

export default defineConfig({
  base: './',
  optimizeDeps: {
    exclude: ['@anomaorg/arm-bindings'],
  },
  build: {
    outDir: 'docs',
    emptyOutDir: true,
    target: 'esnext',
  },
});
