import { createRoot } from 'react-dom/client';
import { QueryClientProvider } from '@tanstack/react-query';
import { RouterProvider } from 'react-router/dom';
import 'antd/dist/reset.css';
import '@/styles/tokens.css';
import '@/styles/page-shell.css';
import '@/styles/page-cards.css';
import '@/styles/dc.css';

import { queryClient } from '@/queryClient';
import { router } from '@/routes';
import { AdminTimeZoneProvider } from '@/time/PanelTimeZone';
import { AppThemeProvider } from '@/theme';

const root = document.getElementById('app');
if (root) {
  createRoot(root).render(
    <AppThemeProvider>
      <QueryClientProvider client={queryClient}>
        <AdminTimeZoneProvider>
          <RouterProvider router={router} />
        </AdminTimeZoneProvider>
      </QueryClientProvider>
    </AppThemeProvider>,
  );
}
