import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

// GitHub Pages project site lives at https://<user>.github.io/crypto-lab-jwt-forge/,
// so production assets must be served from that sub-path. Using the same base for
// build AND preview keeps `vite preview` (which serves the built HTML that already
// hard-codes /crypto-lab-jwt-forge/ asset URLs) working — otherwise the assets 404.
export default defineConfig(() => ({
  base: '/crypto-lab-jwt-forge/',
  plugins: [
    // The Challenge runs student Python in the page. Both files it needs are served
    // from this site: the Python runtime and the take-home kit built from python/.
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'jwt-forge-python-kit.zip',
      prefix: 'jwt-forge-python-kit',
    }),
  ],
  worker: { format: 'es' as const },
  build: { target: 'es2022' },
  test: {
    environment: 'node',
    globals: true,
    include: ['src/**/*.test.ts'],
  },
}));
