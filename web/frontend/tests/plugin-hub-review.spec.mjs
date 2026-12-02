import { test, expect, visit, label, UI_PERMISSIONS } from './fixtures.mjs';

test.use({ appPermissions: [...UI_PERMISSIONS, 'plugins:manage'] });

test('reviewing a slow catalog plan keeps install idle while other plans can be reviewed', async ({ page, mockApi }) => {
    const entries = [
        { id: 'artex', title: 'ARTEX' },
        { id: 'full-chain-sentinel', title: '全链哨兵' }
    ].map(entry => ({
        ...entry, builtin: true, availability: 'plan_available',
        repository: `https://example.invalid/${entry.id}`
    }));
    mockApi.respond('GET', '/api/plugins/catalog', { json: { items: entries } });
    mockApi.respond('GET', '/api/plugins/runtime/probes', { json: { drivers: {} } });
    let finishArtex;
    const pending = new Promise(resolve => { finishArtex = resolve; });
    mockApi.respond('POST', '/api/plugins/install-plans', async ({ body }) => {
        const entry = entries.find(item => item.id === body.catalog_id);
        if (entry.id === 'artex') await pending;
        return { json: {
            plan: { id: entry.id }, manifest: { metadata: entry },
            plan_digest: 'fixture-digest', can_confirm: true
        } };
    });

    await visit(page, 'plugin-hub');
    const cards = page.locator('.cs-ph-card');
    const artex = cards.filter({ hasText: 'ARTEX' });
    const sentinel = cards.filter({ hasText: '全链哨兵' });
    const review = label('pluginHub.reviewPlanTooltip');
    const preparing = label('pluginHub.preparingReview');
    const install = label('pluginHub.oneClickInstallAndOpen');
    const cancel = page.getByRole('button', { name: label('common.cancel'), exact: true });
    try {
        await artex.getByRole('button', { name: review }).click();
        await expect(artex.getByRole('button', { name: preparing })).toHaveAttribute('aria-busy', 'true');
        await expect(artex.getByRole('button', { name: install })).toBeDisabled();
        await expect(sentinel.getByRole('button', { name: install })).toBeEnabled();

        await sentinel.getByRole('button', { name: review }).click();
        await expect(page.getByRole('button', { name: label('pluginHub.confirmInstall') })).toBeVisible();
        await cancel.click();
        await expect(artex.getByRole('button', { name: preparing })).toBeVisible();
    } finally {
        finishArtex();
    }
    await expect(page.getByRole('button', { name: label('pluginHub.confirmInstall') })).toBeVisible();
    await cancel.click();
    await expect(artex.getByRole('button', { name: install })).toBeEnabled();
    expect(mockApi.writes().map(call => [call.path, call.body.catalog_id])).toEqual([
        ['/api/plugins/install-plans', 'artex'], ['/api/plugins/install-plans', 'full-chain-sentinel']
    ]);
});
