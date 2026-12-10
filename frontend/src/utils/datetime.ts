// utils/datetime.ts — the ONE place absolute dates and times are formatted.
//
// The backend sends every event time as Unix seconds (UTC). Rendering them
// into a wall-clock is purely presentation, done here in the admin-chosen
// panel timezone (an IANA name such as "Asia/Tehran"). Neither the server's
// timezone nor the viewer's browser timezone is ever used, so every admin
// sees the same clock for the same event.
//
// Relative phrases ("5 minutes ago") are timezone-free and live in
// utils/format.ts.

export const DEFAULT_TIME_ZONE = 'UTC';

// Intl.DateTimeFormat construction is comparatively expensive; tables render
// hundreds of cells, so formatters are cached per (zone, variant).
const formatterCache = new Map<string, Intl.DateTimeFormat>();

function formatter(timeZone: string, variant: 'datetime' | 'clock' | 'clockSec'): Intl.DateTimeFormat {
  const key = `${timeZone}|${variant}`;
  let f = formatterCache.get(key);
  if (!f) {
    const time = { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' } as const;
    f = new Intl.DateTimeFormat('en-GB', {
      timeZone,
      ...(variant === 'datetime'
        ? { year: 'numeric', month: '2-digit', day: '2-digit', ...time, second: '2-digit' }
        : variant === 'clockSec'
          ? { ...time, second: '2-digit' }
          : time),
    });
    formatterCache.set(key, f);
  }
  return f;
}

export function isValidTimeZone(timeZone: string): boolean {
  if (!timeZone) return false;
  try {
    new Intl.DateTimeFormat('en-GB', { timeZone });
    return true;
  } catch {
    return false;
  }
}

// An unusable zone degrades to UTC rather than throwing mid-render.
export function safeTimeZone(timeZone: string | undefined | null): string {
  return timeZone && isValidTimeZone(timeZone) ? timeZone : DEFAULT_TIME_ZONE;
}

function parts(epochSeconds: number, timeZone: string, variant: 'datetime' | 'clock' | 'clockSec') {
  const out: Record<string, string> = {};
  for (const p of formatter(safeTimeZone(timeZone), variant).formatToParts(epochSeconds * 1000)) {
    out[p.type] = p.value;
  }
  return out;
}

function valid(epochSeconds: number): boolean {
  return Number.isFinite(epochSeconds) && epochSeconds > 0;
}

/** "2026-12-10 14:30:05" in the given zone; '' for 0 / missing. */
export function formatDateTime(epochSeconds: number, timeZone: string): string {
  if (!valid(epochSeconds)) return '';
  const p = parts(epochSeconds, timeZone, 'datetime');
  return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`;
}

/** "14:30" (or "14:30:05" with seconds) in the given zone; '' for 0 / missing. */
export function formatClock(epochSeconds: number, timeZone: string, withSeconds = false): string {
  if (!valid(epochSeconds)) return '';
  const p = parts(epochSeconds, timeZone, withSeconds ? 'clockSec' : 'clock');
  return withSeconds ? `${p.hour}:${p.minute}:${p.second}` : `${p.hour}:${p.minute}`;
}

/** The zone's UTC offset at a given instant, e.g. "UTC+03:30" ("UTC" for zero). */
export function formatUtcOffset(timeZone: string, epochSeconds = Date.now() / 1000): string {
  try {
    const name = new Intl.DateTimeFormat('en-GB', {
      timeZone: safeTimeZone(timeZone),
      timeZoneName: 'longOffset',
    } as Intl.DateTimeFormatOptions)
      .formatToParts(epochSeconds * 1000)
      .find((p) => p.type === 'timeZoneName')?.value;
    if (!name || name === 'GMT' || name === 'GMT+00:00') return 'UTC';
    return name.replace('GMT', 'UTC');
  } catch {
    return '';
  }
}

/** Every IANA zone the browser knows, UTC first. */
export function listTimeZones(): string[] {
  const intl = Intl as typeof Intl & { supportedValuesOf?: (key: 'timeZone') => string[] };
  const zones = intl.supportedValuesOf ? intl.supportedValuesOf('timeZone') : [];
  return [DEFAULT_TIME_ZONE, ...zones.filter((z) => z !== DEFAULT_TIME_ZONE && z !== 'Etc/UTC')];
}
