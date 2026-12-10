import { Outlet } from 'react-router';
import { Layout } from 'antd';

import AppSidebar from '@/layouts/AppSidebar';
import { useWebSocketBridge } from '@/api/websocketBridge';

// Panel frame, structured after 3x-ui's pages (sidebar rail + transparent
// content shell; no topbar).
export default function PanelLayout() {
  useWebSocketBridge();

  return (
    <Layout className="panel-shell" hasSider>
      <AppSidebar />
      <Layout className="content-shell">
        <Layout.Content className="content-area">
          <Outlet />
        </Layout.Content>
      </Layout>
    </Layout>
  );
}
