import { test, expect, ready } from './fixtures.mjs';

test('recovers automatically once on vite:preloadError without infinite reload loops', async ({ page }) => {
    let navigations = 0;
    page.on('framenavigated', frame => {
        if (frame === page.mainFrame()) navigations += 1;
    });

    await page.goto('/static/app/#/chat');
    await ready(page);
    const beforeReload = navigations;

    // First stale CSS/JS preload error after a server upgrade triggers a single document reload.
    await page.evaluate(() => {
        const event = new Event('vite:preloadError', { cancelable: true });
        event.payload = new Error('Unable to preload CSS for https://10.211.55.5:8080/static/app/assets/chat-BkLEInWz.css');
        window.dispatchEvent(event);
    });
    await expect.poll(() => navigations).toBe(beforeReload + 1);
    await ready(page);
    expect(page.url()).toContain('#/chat');

    // Immediate repeat on the same route within the cooldown window must NOT reload again.
    const prevented = await page.evaluate(() => {
        const event = new Event('vite:preloadError', { cancelable: true });
        event.payload = new Error('Unable to preload CSS for https://10.211.55.5:8080/static/app/assets/chat-BkLEInWz.css');
        return !window.dispatchEvent(event);
    });
    expect(prevented).toBe(false);
    expect(navigations).toBe(beforeReload + 1);
});
