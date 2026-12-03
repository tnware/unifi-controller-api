/** Progressive enhancement only: the full reference works without JavaScript. */
export function enhanceCatalogue(root: HTMLElement) {
  if (root.dataset.enhanced) return;
  const search = root.querySelector<HTMLInputElement>('#device-search');
  const type = root.querySelector<HTMLSelectElement>('#device-type');
  const reset = root.querySelector<HTMLButtonElement>('.catalogue-reset');
  const count = root.querySelector<HTMLElement>('.catalogue-count');
  const empty = root.querySelector<HTMLElement>('.catalogue-empty');
  const controls = root.querySelector<HTMLElement>('.catalogue-controls');
  if (!search || !type || !reset || !count || !empty || !controls) return;
  root.dataset.enhanced = 'true';
  const rows = Array.from(root.querySelectorAll<HTMLDetailsElement>('.device-entry'));
  const params = new URL(window.location.href).searchParams;
  search.value = params.get('q') ?? '';
  const requestedType = params.get('type') ?? '';
  type.value = Array.from(type.options).some((option) => option.value === requestedType) ? requestedType : '';

  function filter(syncUrl = true) {
    const terms = search!.value.trim().toLocaleLowerCase('en').split(/\s+/).filter(Boolean);
    let visible = 0;
    for (const row of rows) {
      row.hidden = Boolean(type!.value && row.dataset.type !== type!.value) ||
        !terms.every((term) => (row.dataset.search ?? '').includes(term));
      if (!row.hidden) visible++;
    }
    count!.textContent = `${visible} of ${rows.length} models`;
    empty!.hidden = visible !== 0;
    reset!.hidden = !search!.value && !type!.value;
    if (syncUrl) {
      const url = new URL(window.location.href);
      if (search!.value) url.searchParams.set('q', search!.value); else url.searchParams.delete('q');
      if (type!.value) url.searchParams.set('type', type!.value); else url.searchParams.delete('type');
      window.history.replaceState(null, '', url);
    }
  }

  function revealHash() {
    let id: string;
    try { id = decodeURIComponent(window.location.hash.slice(1)); } catch { return; }
    const target = rows.find((row) => row.id === id);
    if (!target) return;
    if (target.hidden) {
      search!.value = '';
      type!.value = '';
      filter();
    }
    target.open = true;
    target.scrollIntoView({ block: 'center' });
    target.querySelector('summary')?.focus({ preventScroll: true });
  }

  search.addEventListener('input', () => filter());
  type.addEventListener('change', () => filter());
  reset.addEventListener('click', () => {
    search.value = '';
    type.value = '';
    filter();
    search.focus();
  });
  window.addEventListener('hashchange', revealHash);
  filter(false);
  controls.hidden = false;
  // Initial native fragment navigation can otherwise steal focus back to body.
  if (document.readyState === 'complete') requestAnimationFrame(revealHash);
  else window.addEventListener('load', () => requestAnimationFrame(revealHash), { once: true });
}
