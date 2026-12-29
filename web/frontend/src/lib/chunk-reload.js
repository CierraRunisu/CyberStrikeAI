const RELOAD_STORAGE_KEY = 'csai-chunk-reload';
const RELOAD_COOLDOWN_MS = 15000;

const STALE_CHUNK_PATTERN = /Unable to preload CSS|Failed to fetch dynamically imported module|Importing a module script failed|error loading dynamically imported module|Loading chunk [\w-]+ failed|Loading CSS chunk [\w-]+ failed/i;

export function isStaleChunkError(error) {
    const message = String(error?.message || error || '');
    return STALE_CHUNK_PATTERN.test(message);
}

function currentRouteKey(loc = window.location) {
    return `${loc.pathname || ''}${loc.search || ''}${loc.hash || ''}`;
}

export function reloadOnceForStaleChunk({
    storage = window.sessionStorage,
    location = window.location,
    now = Date.now(),
    reload = () => location.reload()
} = {}) {
    const route = currentRouteKey(location);
    try {
        const raw = storage?.getItem(RELOAD_STORAGE_KEY);
        if (raw) {
            const parsed = JSON.parse(raw);
            if (parsed && parsed.route === route && Number.isFinite(parsed.at) && (now - parsed.at) < RELOAD_COOLDOWN_MS) {
                return false;
            }
        }
        storage?.setItem(RELOAD_STORAGE_KEY, JSON.stringify({ route, at: now }));
    } catch {
        // Storage may be blocked in strict privacy modes; avoid unguarded auto-reload loops.
        return false;
    }
    reload();
    return true;
}

export function installChunkPreloadRecovery(target = window) {
    if (!target || typeof target.addEventListener !== 'function') return () => {};
    const onPreloadError = event => {
        if (reloadOnceForStaleChunk()) {
            event.preventDefault();
        }
    };
    target.addEventListener('vite:preloadError', onPreloadError);
    return () => target.removeEventListener('vite:preloadError', onPreloadError);
}
