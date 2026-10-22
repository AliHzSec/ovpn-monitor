import { createContext, useCallback, useContext, useLayoutEffect, useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { ConfigProvider, theme as antdTheme } from 'antd';
import type { ThemeConfig } from 'antd';

// Light/dark theme, ported from 3x-ui's hooks/useTheme.tsx with the ultra-dark
// mode dropped. Two modes only, persisted under the same 'dark-mode' key.
const STORAGE_DARK = 'dark-mode';

function readBool(key: string, fallback: boolean): boolean {
  const raw = localStorage.getItem(key);
  if (raw === null) return fallback;
  return raw === 'true';
}

function applyDom(isDark: boolean) {
  document.body.classList.remove('dark', 'light');
  document.body.classList.add(isDark ? 'dark' : 'light');
  const msg = document.getElementById('message');
  if (msg) {
    msg.classList.remove('dark', 'light');
    msg.classList.add(isDark ? 'dark' : 'light');
  }
}

// module load so the document is in the right theme before React mounts.
const initialDark = readBool(STORAGE_DARK, true);
applyDom(initialDark);

// Dark tokens follow the designer's palette (VPN Monitor.dc.html): page
// #0b0d0f, cards #101316, text #e6e9ec, primary #7aa2f7. Secondary greys and
// borders are lifted a step above the mock's (#8b949e/#6e7681/#1a1e22) for
// legible contrast; keep them in sync with body.dark in styles/tokens.css.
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
  fontFamily: "'IBM Plex Sans', system-ui, sans-serif",
  fontFamilyCode: "'IBM Plex Mono', ui-monospace, monospace",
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
  titleFontSize: 12,
};
const LIGHT_CONTRAST_TOKENS = {
  colorTextDescription: 'rgba(0, 0, 0, 0.58)',
  colorTextTertiary: 'rgba(0, 0, 0, 0.58)',
  colorTextPlaceholder: '#767676',
  colorError: '#cf1322',
  colorErrorText: '#cf1322',
  colorSuccessText: '#237804',
};
const LIGHT_BUTTON_TOKENS = {
  colorPrimary: '#0958d9',
  colorPrimaryHover: '#2468e5',
  colorPrimaryActive: '#073ea8',
};
const FONT_TOKENS = {
  fontFamily: "'IBM Plex Sans', system-ui, sans-serif",
  fontFamilyCode: "'IBM Plex Mono', ui-monospace, monospace",
};
// Base size + control heights for both modes. antd's 14px/32px defaults sat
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

export function buildAntdThemeConfig(isDark: boolean): ThemeConfig {
  if (!isDark) {
    return {
      ...SHARED_STYLE_CONFIG,
      algorithm: antdTheme.defaultAlgorithm,
      token: { ...LIGHT_CONTRAST_TOKENS, ...FONT_TOKENS, ...SIZE_TOKENS },
      components: {
        Statistic: STATISTIC_TOKENS,
        Button: LIGHT_BUTTON_TOKENS,
      },
    };
  }
  return {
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
}

interface ThemeContextValue {
  isDark: boolean;
  toggleTheme: () => void;
  antdThemeConfig: ThemeConfig;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [isDark, setIsDark] = useState<boolean>(initialDark);

  useLayoutEffect(() => {
    applyDom(isDark);
    localStorage.setItem(STORAGE_DARK, String(isDark));
  }, [isDark]);

  const toggleTheme = useCallback(() => setIsDark((v) => !v), []);

  const antdThemeConfig = useMemo(() => buildAntdThemeConfig(isDark), [isDark]);

  const value = useMemo<ThemeContextValue>(
    () => ({ isDark, toggleTheme, antdThemeConfig }),
    [isDark, toggleTheme, antdThemeConfig],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

// ConfigProvider bound to the live theme: mount it inside <ThemeProvider> and
// every antd subtree below it follows toggleTheme().
export function ThemedConfigProvider({ children }: { children: ReactNode }) {
  const { antdThemeConfig } = useTheme();
  return <ConfigProvider theme={antdThemeConfig}>{children}</ConfigProvider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error('useTheme must be used inside <ThemeProvider>');
  return ctx;
}
