import type { ReactNode } from 'react';

interface PageShellProps {
  title: ReactNode;
  /** One-line explanation under the title. */
  description?: ReactNode;
  /** Right side of the header: page status, filters or actions. */
  actions?: ReactNode;
  /** Element placed before the title (e.g. a back button). */
  leading?: ReactNode;
  children?: ReactNode;
  className?: string;
}

// Shared page scaffold used by every panel page: header row (optional leading
// control, title + description, right-side actions) above the page grid. Page
// classes carry the shell styling from styles/page-shell.css.
export default function PageShell({
  title,
  description,
  actions,
  leading,
  children,
  className,
}: PageShellProps) {
  return (
    <div className={className ?? 'overview-page'}>
      <header className="page-header">
        <div className="page-heading">
          {leading}
          <h1 className="page-title">{title}</h1>
          {description ? <p className="page-description">{description}</p> : null}
        </div>
        {actions ? <div className="page-actions">{actions}</div> : null}
      </header>
      <div className="page-grid">{children}</div>
    </div>
  );
}
