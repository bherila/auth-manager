/**
 * Marks one sidebar entry as the current page. The sidebar is rendered by the server; a page
 * that switches views without a reload (the directory's People and Groups) keeps it in step.
 */
export function markNav(id: string): void {
  document.querySelectorAll<HTMLAnchorElement>('[data-provider-shell] a[data-nav]').forEach((link) => {
    if (link.dataset.nav === id) {
      link.setAttribute('aria-current', 'page');
      // The bar that opens the links on a phone names the current page.
      const bar = link.closest('details')?.querySelector('.ui-nav-menu-current');
      const label = link.querySelector('.ui-nav-label')?.textContent;
      if (bar && label) bar.textContent = label;
    } else if (['people', 'groups'].includes(link.dataset.nav ?? '')) {
      link.removeAttribute('aria-current');
    }
  });
}

/** A sidebar link to a view of this page switches the view instead of reloading. */
export function onNav(id: string, handler: () => void): () => void {
  const links = Array.from(document.querySelectorAll<HTMLAnchorElement>(`[data-provider-shell] a[data-nav="${id}"]`));
  const link = (event: MouseEvent): HTMLElement | null => event.currentTarget instanceof HTMLElement ? event.currentTarget : null;
  const listener = (event: MouseEvent): void => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    link(event)?.closest('details')?.removeAttribute('open');
    handler();
  };
  links.forEach((element) => element.addEventListener('click', listener));

  return () => links.forEach((element) => element.removeEventListener('click', listener));
}
