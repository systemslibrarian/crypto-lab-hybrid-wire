import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-hybrid-wire/',
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'hybrid-wire-python-kit.zip', prefix: 'hybrid-wire-python-kit' }),
  ],
  test: {
    environment: 'node',
    include: ['src/__tests__/**/*.test.ts', 'src/challenge/**/*.test.ts'],
  },
});
