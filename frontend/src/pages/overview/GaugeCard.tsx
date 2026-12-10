// GaugeCard — resource monitor tile from the designer's mock
// (VPN Monitor.dc.html): uppercase kicker head, a 270° arc gauge with the
// percent and a Normal/Warning/Critical status inside, and a mono detail line
// below. Per-metric warn/critical bands are the mock's band() thresholds.

const BANDS = {
  cpu: [70, 90],
  ram: [70, 85],
  swap: [20, 50],
  disk: [80, 90],
} as const;

export type GaugeBandKey = keyof typeof BANDS;

function band(key: GaugeBandKey, pct: number): { color: string; status: string } {
  const [warn, crit] = BANDS[key];
  if (pct > crit) return { color: 'var(--color-error)', status: 'Critical' };
  if (pct >= warn) return { color: 'var(--color-warning)', status: 'Warning' };
  return { color: 'var(--color-success)', status: 'Normal' };
}

interface GaugeCardProps {
  bandKey: GaugeBandKey;
  label: string;
  pct: number;
  detail: string;
}

export default function GaugeCard({ bandKey, label, pct, detail }: GaugeCardProps) {
  const { color, status } = band(bandKey, pct);
  const clamped = Number.isFinite(pct) ? Math.min(100, Math.max(0, pct)) : 0;
  const empty = clamped <= 0;

  return (
    <section className="dc-card">
      <div className="dc-card-head">{label}</div>
      <div className="ovp-gauge-body">
        <div className="ovp-gauge">
          <svg viewBox="0 0 100 100" className="ovp-gauge-svg">
            <path
              d="M 18.89 81.11 A 44 44 0 1 1 81.11 81.11"
              fill="none"
              stroke="var(--dc-track)"
              strokeWidth="7"
              strokeLinecap="round"
            />
            <path
              d="M 18.89 81.11 A 44 44 0 1 1 81.11 81.11"
              fill="none"
              stroke={color}
              strokeWidth="7"
              // pathLength normalizes the 270° arc to 100 units, so the dash
              // length equals the percentage and fills clockwise from the
              // bottom-left endpoint toward the bottom-right one.
              //
              // The gap is 200 (> the whole path) so the dash pattern can
              // never repeat inside the arc. With a gap of exactly 100 the
              // next dash began at the right endpoint, and a zero-length dash
              // with round caps still paints a dot — which is what left a dot
              // on both ends at 0%.
              //
              // At exactly 0% the fill is fully suppressed: butt caps (a
              // zero-length butt dash paints nothing) and zero opacity, so
              // only the neutral track remains.
              pathLength={100}
              strokeDasharray={`${clamped} 200`}
              strokeLinecap={empty ? 'butt' : 'round'}
              strokeOpacity={empty ? 0 : 1}
              className="ovp-gauge-fill"
            />
          </svg>
          <div className="ovp-gauge-center">
            <div className="ovp-gauge-value">
              <div className="ovp-gauge-num" style={{ color }}>
                {pct.toFixed(1)}
              </div>
              <div className="ovp-gauge-unit">%</div>
            </div>
            <div className="ovp-gauge-status" style={{ color }}>
              {status}
            </div>
          </div>
        </div>
        <div className="ovp-gauge-detail">{detail}</div>
      </div>
    </section>
  );
}
