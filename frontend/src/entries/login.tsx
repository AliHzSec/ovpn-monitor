import { createRoot } from 'react-dom/client';
import 'antd/dist/reset.css';
import '@/styles/tokens.css';
import '@/styles/page-shell.css';
import '@/styles/page-cards.css';
import '@/styles/dc.css';

import LoginPage from '@/pages/login/LoginPage';
import { AppThemeProvider } from '@/theme';

const root = document.getElementById('app');
if (root) {
  createRoot(root).render(
    <AppThemeProvider>
      <LoginPage />
    </AppThemeProvider>,
  );
}
