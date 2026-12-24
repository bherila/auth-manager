import type { AppSwitcherConfig, RelyingApplication } from 'bwh-auth';
import { AppSwitcher } from 'bwh-auth';
import { installNavigation } from 'bwh-ui/nav-menu';
import { useState } from 'react';
import { createRoot } from 'react-dom/client';

import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { webUrl } from '@/lib/safe-url';
import { tint } from '@/lib/tint';

interface ShellData {
  switcher: AppSwitcherConfig;
  /** Artwork by application key, https only. */
  icons: Record<string, string>;
}

/** The provider knows every application's artwork, including icons hosted elsewhere. */
function TileIcon({ application, icon }: { application: RelyingApplication; icon: string | undefined }) {
  const [failed, setFailed] = useState(false);
  const src = webUrl(icon);

  return (
    <span aria-hidden="true" className={`relative flex size-12 shrink-0 items-center justify-center overflow-hidden rounded-2xl shadow-sm ring-1 ring-black/5 sm:size-14 dark:ring-white/10 ${tint(application.key)}`}>
      <svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
        <rect x="2" y="4" width="20" height="16" rx="2" />
        <path d="M10 4v4 M2 8h20 M6 4v4" />
      </svg>
      {src !== undefined && !failed ? (
        <img alt="" src={src} width={56} height={56} decoding="async" referrerPolicy="no-referrer" onError={() => setFailed(true)}
          className="absolute inset-0 size-full bg-white object-cover dark:bg-slate-900" />
      ) : null}
    </span>
  );
}

function readData(): ShellData | null {
  const element = document.getElementById('provider-shell-data');
  if (element === null) return null;
  try {
    return JSON.parse(element.textContent ?? '') as ShellData;
  } catch {
    return null;
  }
}

const mount = document.getElementById('provider-app-switcher');
const data = readData();
if (mount !== null && data !== null) {
  createRoot(mount).render(
    <AppSwitcher config={data.switcher} components={{ Button }} copy={{ trigger: t('Switch apps'), title: t('Your applications'), all: t('All applications'), account: t('Account and security') }}
      renderIcon={(application) => <TileIcon application={application} icon={data.icons[application.key]} />} />,
  );
}

installNavigation();
