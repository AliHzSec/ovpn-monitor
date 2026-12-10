import { createRoot } from 'react-dom/client';
import { QueryClientProvider } from '@tanstack/react-query';
import 'antd/dist/reset.css';
import '@/styles/tokens.css';
import '@/styles/page-shell.css';
import '@/styles/page-cards.css';
import '@/styles/dc.css';

import { queryClient } from '@/queryClient';
import PortalPage from '@/pages/portal/PortalPage';
import { AppThemeProvider } from '@/theme';

const root = document.getElementById('app');
if (root) {
  createRoot(root).render(
    <AppThemeProvider>
      <QueryClientProvider client={queryClient}>
        <PortalPage />
      </QueryClientProvider>
    </AppThemeProvider>,
  );
}
