import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { CSSProperties } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { Drawer, Layout, Menu } from 'antd';
import type { MenuProps } from 'antd';
import {
  CloseOutlined,
  DashboardOutlined,
  FileTextOutlined,
  LogoutOutlined,
  MenuOutlined,
  PushpinFilled,
  PushpinOutlined,
  SettingOutlined,
  TeamOutlined,
} from '@ant-design/icons';

import { useServerStats } from '@/api/queries/useServerStats';
import './AppSidebar.css';

const RAIL_WIDTH = 72;
const SIDER_WIDTH = 232;
const SIDEBAR_PINNED_KEY = 'sidebar-pinned';
const LOGOUT_PATH = '/panel/logout';

let hoveredAcrossRemounts = false;

function readSidebarPinned() {
  try {
    return localStorage.getItem(SIDEBAR_PINNED_KEY) === 'true';
  } catch {
    return false;
  }
}

function saveSidebarPinned(pinned: boolean) {
  try {
    localStorage.setItem(SIDEBAR_PINNED_KEY, String(pinned));
  } catch {}
}

// Settings sub-items keep the designer's small dot marker (blue when active);
// top-level items carry an icon so the collapsed rail stays readable.
function navDot() {
  return <span className="sb-dot" />;
}

export default function AppSidebar() {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const { data: stats } = useServerStats();
  const clientTotal = stats?.client_total ?? 0;

  const [hovered, setHovered] = useState(() => hoveredAcrossRemounts);
  const [pinned, setPinned] = useState(readSidebarPinned);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const railCollapsed = !hovered && !pinned;
  const railStyle = useMemo(
    () => ({ '--sider-rail': `${pinned ? SIDER_WIDTH : RAIL_WIDTH}px` }) as CSSProperties,
    [pinned],
  );
  const rootRef = useRef<HTMLDivElement>(null);

  const updateHovered = useCallback((value: boolean) => {
    hoveredAcrossRemounts = value;
    setHovered(value);
  }, []);

  const togglePinned = useCallback(() => {
    const next = !pinned;
    saveSidebarPinned(next);
    setPinned(next);
  }, [pinned]);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const el = rootRef.current;
      if (el) updateHovered(el.matches(':hover'));
    }, 150);
    return () => window.clearTimeout(timer);
  }, [updateHovered]);

  // Client detail pages (/panel/clients/<name>[...]) keep Clients lit;
  // settings sections match exactly; everything else falls back to Overview.
  const selectedKey = pathname.startsWith('/panel/clients')
    ? '/panel/clients'
    : pathname.startsWith('/panel/logs')
      ? '/panel/logs'
      : pathname.startsWith('/settings')
        ? pathname
        : '/panel';

  const onSettings = pathname.startsWith('/settings');
  const [openKeys, setOpenKeys] = useState<string[]>(() => (onSettings ? ['/settings'] : []));
  if (onSettings && !openKeys.includes('/settings')) {
    setOpenKeys([...openKeys, '/settings']);
  }

  const onMenuClick = useCallback<NonNullable<MenuProps['onClick']>>(
    ({ key }) => {
      if (key === LOGOUT_PATH) {
        window.location.href = LOGOUT_PATH;
        return;
      }
      navigate(key);
    },
    [navigate],
  );

  // ovpn-monitor's existing menu, restyled after the designer's mock: dot
  // markers instead of icons, Clients carries the registered-client count.
  const settingsChildren: NonNullable<MenuProps['items']> = [
    { key: '/settings/general', icon: navDot(), label: 'General' },
    { key: '/settings/openvpn', icon: navDot(), label: 'OpenVPN' },
    { key: '/settings/wireguard', icon: navDot(), label: 'WireGuard' },
  ];

  const navItems: MenuProps['items'] = [
    { key: '/panel', icon: <DashboardOutlined className="sb-icon" />, label: 'Overview', title: '' },
    {
      key: '/panel/clients',
      icon: <TeamOutlined className="sb-icon" />,
      label: (
        <span className="sb-label">
          Clients
          {clientTotal > 0 && <span className="sb-count">{clientTotal}</span>}
        </span>
      ),
      title: '',
    },
    {
      key: '/panel/logs',
      icon: <FileTextOutlined className="sb-icon" />,
      label: 'Service logs',
      title: '',
    },
    {
      key: '/settings',
      icon: <SettingOutlined className="sb-icon" />,
      label: 'Settings',
      children: settingsChildren,
    },
  ];

  const utilItems: MenuProps['items'] = [
    {
      key: LOGOUT_PATH,
      icon: <LogoutOutlined className="sb-icon" />,
      label: 'Log out',
      title: '',
      className: 'sb-logout',
    },
  ];

  return (
    <div
      ref={rootRef}
      className={`ant-sidebar${pinned ? ' sidebar-pinned' : ''}`}
      style={railStyle}
      onMouseEnter={() => updateHovered(true)}
      onMouseLeave={() => updateHovered(false)}
    >
      <Layout.Sider
        theme="dark"
        width={SIDER_WIDTH}
        collapsedWidth={RAIL_WIDTH}
        collapsed={railCollapsed}
      >
        <div className="sider-brand">
          <div className="brand-block">
            <span className="brand-dot" />
            {!railCollapsed && <span className="brand-text">Server Monitor</span>}
          </div>
          {!railCollapsed && (
            <div className="brand-actions">
              <button
                type="button"
                className="sidebar-pin"
                aria-label="Pin sidebar"
                aria-pressed={pinned}
                title={pinned ? 'Unpin sidebar' : 'Pin sidebar'}
                onClick={togglePinned}
              >
                {pinned ? <PushpinFilled /> : <PushpinOutlined />}
              </button>
            </div>
          )}
        </div>
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[selectedKey]}
          openKeys={railCollapsed ? undefined : openKeys}
          onOpenChange={(keys) => setOpenKeys(keys as string[])}
          className="sider-nav"
          items={navItems}
          onClick={onMenuClick}
        />
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[selectedKey]}
          className="sider-utility"
          items={utilItems}
          onClick={onMenuClick}
        />
      </Layout.Sider>

      <Drawer
        placement="left"
        closable={false}
        open={drawerOpen}
        size="min(82vw, 320px)"
        styles={{
          wrapper: { padding: 0 },
          body: { padding: 0, display: 'flex', flexDirection: 'column', height: '100%' },
          header: { display: 'none' },
        }}
        onClose={() => setDrawerOpen(false)}
      >
        <div className="drawer-header">
          <div className="brand-block">
            <span className="brand-dot" />
            <span className="drawer-brand">Server Monitor</span>
          </div>
          <div className="drawer-header-actions">
            <button
              className="drawer-close"
              type="button"
              aria-label="Close menu"
              onClick={() => setDrawerOpen(false)}
            >
              <CloseOutlined />
            </button>
          </div>
        </div>
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[selectedKey]}
          openKeys={openKeys}
          onOpenChange={(keys) => setOpenKeys(keys as string[])}
          className="drawer-menu drawer-nav"
          items={navItems}
          onClick={(info) => {
            onMenuClick(info);
            setDrawerOpen(false);
          }}
        />
        <Menu
          theme="dark"
          mode="inline"
          selectedKeys={[selectedKey]}
          className="drawer-menu drawer-utility"
          items={utilItems}
          onClick={(info) => {
            onMenuClick(info);
            setDrawerOpen(false);
          }}
        />
      </Drawer>

      {/* Phones: a slim top bar replaces the rail (see AppSidebar.css). */}
      <div className="mobile-bar">
        <button
          className="drawer-handle"
          type="button"
          aria-label="Open menu"
          aria-expanded={drawerOpen}
          onClick={() => setDrawerOpen(true)}
        >
          <MenuOutlined />
        </button>
        <div className="brand-block">
          <span className="brand-dot" />
          <span className="drawer-brand">Server Monitor</span>
        </div>
      </div>
    </div>
  );
}
