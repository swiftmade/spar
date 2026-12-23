import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClientProvider } from '@tanstack/react-query';
import { App } from './App';
import { DecisionsProvider } from './decisions';
import { queryClient } from './queries';
import '@fontsource-variable/geist';
import '@fontsource-variable/geist-mono';
import './styles.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <DecisionsProvider>
        <App />
      </DecisionsProvider>
    </QueryClientProvider>
  </StrictMode>,
);
