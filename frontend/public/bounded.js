// A request that always ends: it has a time limit, it can be cancelled (by the caller or when the person navigates away), and it says which of those happened. Pure: the fetch function is passed in,
// so it is tested without a browser (frontend/test/exposure.test.cjs). lib.js wraps it as apiBounded().
export class BoundedError extends Error { constructor(kind, message) { super(message); this.kind = kind; this.status = 0; } }

/** -> the Response. Throws BoundedError('timeout' | 'cancelled'), or the network error itself. `signal` cancels it; `timeoutMs` bounds it. */
export async function boundedFetch(fetchImpl, url, init = {}, { timeoutMs = 30000, signal } = {}) {
  const ctl = new AbortController(); let timedOut = false; const timer = setTimeout(() => { timedOut = true; ctl.abort(); }, timeoutMs);
  const onAbort = () => ctl.abort(); if (signal) { if (signal.aborted) ctl.abort(); else signal.addEventListener('abort', onAbort, { once: true }); }
  try { return await fetchImpl(url, { ...init, signal: ctl.signal }); }
  catch (e) {
    if (e && e.name === 'AbortError') throw new BoundedError(timedOut ? 'timeout' : 'cancelled', timedOut ? `The server did not answer within ${Math.round(timeoutMs / 1000)} seconds.` : 'The request was cancelled.');
    throw e;
  } finally { clearTimeout(timer); if (signal) signal.removeEventListener('abort', onAbort); }
}

/** an AbortSignal that fires when the person leaves the page (the address changes): a request still running for a view nobody is looking at is cancelled. `target` is window in the console. */
export function navigationSignal(target) {
  const ctl = new AbortController(); const stop = () => { ctl.abort(); target.removeEventListener('hashchange', stop); }; target.addEventListener('hashchange', stop, { once: true }); return ctl.signal;
}
/** the words for a failed load, and whether trying again can help */
export function failureOf(e) {
  const kind = e && e.kind; const status = e && e.status;
  if (kind === 'timeout') return { title: 'The server took too long', text: e.message + ' The evidence sources may be slow right now. Nothing was lost: try again.', retry: true };
  if (kind === 'cancelled') return { title: 'Cancelled', text: 'The request was cancelled.', retry: true };
  if (status === 404) return { title: 'Not found', text: (e && e.message) || 'This record does not exist.', retry: false };
  if (status === 403) return { title: 'Not allowed', text: 'Your role may not read this view.', retry: false };
  if (status === 400) return { title: 'Invalid request', text: (e && e.message) || 'The request was not valid.', retry: false };
  if (status >= 500 || status === 0 || status === undefined) return { title: 'The data could not be read', text: ((e && e.message) || 'The server did not answer.') + (/try again/i.test((e && e.message) || '') ? '' : ' Try again.'), retry: true };
  return { title: 'The data could not be read', text: (e && e.message) || 'The request failed.', retry: true };
}
