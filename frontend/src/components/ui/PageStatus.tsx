interface PageStatusProps {
  /** Epoch ms of the last successful data refresh; 0 while nothing loaded. */
  updatedAt: number;
  /** True when the latest refresh failed and the shown data is stale. */
  stale?: boolean;
}

function clock(ms: number): string {
  return new Date(ms).toLocaleTimeString('en-GB');
}

// Freshness indicator for a page header's right side: when the data on screen
// was last refreshed. Green dot while fresh, amber when the latest refresh
// failed, so a frozen page never looks live.
export default function PageStatus({ updatedAt, stale = false }: PageStatusProps) {
  return (
    <div className={`page-status${stale ? ' is-stale' : ''}`} role="status">
      <span className="page-status-dot" />
      {updatedAt ? `${stale ? 'Last updated' : 'Updated'} ${clock(updatedAt)}` : 'Loading…'}
    </div>
  );
}
