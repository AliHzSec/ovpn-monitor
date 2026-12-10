import type { ReactNode } from 'react';
import { App, ConfigProvider, theme as antdTheme } from 'antd';
import type { ThemeConfig } from 'antd';

// The panel is dark-only. This module owns the single antd theme; the matching
// CSS custom properties live on :root in styles/tokens.css.

// Dark tokens follow the designer's palette (VPN Monitor.dc.html): page
// #0b0d0f, cards #101316, text #e6e9ec, primary #7aa2f7. Secondary greys and
// borders are lifted a step above the mock's (#8b949e/#6e7681/#1a1e22) for
// legible contrast; keep them in sync with :root in styles/tokens.css.
const DARK_TOKENS = {
  colorBgBase: '#0b0d0f',
  colorBgLayout: '#0b0d0f',
  colorBgContainer: '#101316',
  colorBgElevated: '#16191d',
  colorPrimary: '#7aa2f7',
  colorSuccess: '#3fb950',
  colorWarning: '#d29922',
  colorError: '#f85149',
  colorText: '#e6e9ec',
  colorTextSecondary: '#9da5ae',
  colorTextTertiary: '#838c96',
  colorTextQuaternary: '#69727c',
  colorTextDescription: '#69727c',
  colorBorder: '#1f2429',
  colorBorderSecondary: '#1a1f24',
  fontFamily: "'ABeeZee', sans-serif",
  fontFamilyCode: "'ABeeZee', sans-serif",
};
const DARK_LAYOUT_TOKENS = {
  bodyBg: '#0b0d0f',
  headerBg: '#0b0d0f',
  headerColor: '#e6e9ec',
  footerBg: '#0b0d0f',
  siderBg: '#0b0d0f',
  triggerBg: '#101316',
  triggerColor: '#e6e9ec',
};
const DARK_MENU_TOKENS = {
  darkItemBg: '#0b0d0f',
  darkSubMenuItemBg: '#0b0d0f',
  darkPopupBg: '#101316',
};
const DARK_CARD_TOKENS = {
  colorBorderSecondary: '#1f2429',
  borderRadiusLG: 10,
};
const DARK_TABLE_TOKENS = {
  headerBg: '#16191d',
  headerColor: '#838c96',
  headerSplitColor: 'transparent',
  borderColor: '#1a1f24',
  rowHoverBg: '#1c232b',
  rowSelectedBg: '#1b2026',
  rowSelectedHoverBg: '#1f2429',
};
const DARK_SEGMENTED_TOKENS = {
  trackBg: '#0b0d0f',
  itemColor: '#9da5ae',
  itemHoverBg: '#171c21',
  itemHoverColor: '#e6e9ec',
  itemSelectedBg: '#1e2a40',
  itemSelectedColor: '#7aa2f7',
};
const DARK_MODAL_TOKENS = {
  contentBg: '#101316',
  headerBg: '#101316',
  titleColor: '#e6e9ec',
};
const DARK_TOOLTIP_TOKENS = {
  colorBgDefault: '#16191d',
  colorTextLightSolid: '#c9d1d9',
};
const STATISTIC_TOKENS = {
  contentFontSize: 19,
  titleFontSize: 14,
};
// Base size + control heights . antd's 14px/32px defaults sat
// under the panel's fluid type scale (styles/tokens.css); 15px with 36px
// controls keeps inputs, buttons and the filter tabs proportional to it and
// comfortably clickable. Component-level font sizes are further overridden
// with the fluid --fs-* steps in styles/dc.css.
const SIZE_TOKENS = {
  fontSize: 15,
  controlHeight: 36,
  controlHeightSM: 28,
  controlHeightLG: 42,
  borderRadius: 8,
};

// hashed:false drops the `:where(.css-<hash>)` wrapper antd puts around every
// rule. It costs nothing in specificity — `:where()` contributes zero, so the
// panel's own `.ant-*` overrides still win — and it removes thousands of
// wrappers from what the browser has to parse.
//
// cssVar.key pins the CSS-variable scope. Every entry mounts its own
// ConfigProvider, and without a fixed key each mints a fresh useId-derived
// scope, so the token block would be re-serialised and re-injected under a new
// class instead of reusing the one already in the head.
const SHARED_STYLE_CONFIG = {
  hashed: false,
  cssVar: { key: 'ovpn' },
} as const;

const THEME_CONFIG: ThemeConfig = {
  ...SHARED_STYLE_CONFIG,
  algorithm: antdTheme.darkAlgorithm,
  token: { ...DARK_TOKENS, ...SIZE_TOKENS },
  components: {
    Layout: DARK_LAYOUT_TOKENS,
    Menu: DARK_MENU_TOKENS,
    Card: DARK_CARD_TOKENS,
    Table: DARK_TABLE_TOKENS,
    Segmented: DARK_SEGMENTED_TOKENS,
    Modal: DARK_MODAL_TOKENS,
    Tooltip: DARK_TOOLTIP_TOKENS,
    Statistic: STATISTIC_TOKENS,
  },
};

// Wraps an entry's tree in the dark ConfigProvider plus antd's <App>, so
// App.useApp()'s modal/message render inside the theme context. (The static
// Modal.confirm / message.* APIs render outside it and come out unthemed — use
// App.useApp() instead.) component={false} keeps <App> from adding a wrapper
// element around the page.
export function AppThemeProvider({ children }: { children: ReactNode }) {
  return (
    <ConfigProvider theme={THEME_CONFIG}>
      <App component={false}>{children}</App>
    </ConfigProvider>
  );
}
