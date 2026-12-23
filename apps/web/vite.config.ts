import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  // In development the UI runs on Vite and talks to the server on :3000.
  server: { proxy: { '/api': 'http://localhost:3000' } },
});
