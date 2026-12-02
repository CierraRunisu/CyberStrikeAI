import { test, expect, visit, label, UI_PERMISSIONS } from './fixtures.mjs';

test.use({ appPermissions: [...UI_PERMISSIONS, 'plugins:manage'] });

const plans = '/api/plugins/install-plans';
const entries = [
    { id: 'artex', title: 'ARTEX' },
    { id: 'full-chain-sentinel', title: '全链哨兵' }
].map(entry => ({
    ...entry, builtin: true, availability: 'plan_available',
    repository: `https://example.invalid/${entry.id}`
}));

function responseFor(entry, artifact) {
    return { json: {
        plan: { id: entry.id, platform: { os: 'linux', arch: 'arm64' }, artifact },
        manifest: { metadata: { ...entry, version: '1.0' } },
        plan_digest: 'fixture-digest', can_confirm: true
    } };
}

function reviewButton(page, entry) {
    return page.locator('.cs-ph-card').filter({ hasText: entry.title })
        .getByRole('button', { name: label('pluginHub.reviewPlanTooltip') });
}

test.beforeEach(async ({ mockApi }) => {
    mockApi.respond('GET', '/api/plugins/catalog', { json: { items: entries } });
    mockApi.respond('GET', '/api/plugins/runtime/probes', { json: { drivers: {} } });
});

test.afterEach(async ({ mockApi }) => {
    expect(mockApi.writes().every(call => call.path === plans)).toBe(true);
});

test('ARTEX review opens while the plan is pending and shows the locked images on success', async ({ page, mockApi }) => {
    const { promise, resolve } = Promise.withResolvers();
    mockApi.respond('POST', plans, () => promise);
    await visit(page, 'plugin-hub');
    await reviewButton(page, entries[0]).click();

    const dialog = page.getByRole('dialog');
    const confirm = dialog.getByRole('button', { name: label('pluginHub.confirmInstall') });
    try {
        await expect(dialog.getByText(label('pluginHub.planApprovalTitle'))).toBeVisible();
        await expect(dialog.getByText('ARTEX', { exact: true })).toBeVisible();
        await expect(dialog.getByRole('status')).toContainText(label('pluginHub.preparingReview'));
        await expect(confirm).toBeDisabled();
        await expect(page.locator('.cs-ph-card').filter({ hasText: 'ARTEX' })
            .getByRole('button', { name: label('pluginHub.oneClickInstallAndOpen') })).toBeDisabled();
    } finally {
        resolve(responseFor(entries[0], { driver: 'container', services: [
            { name: 'artex', requestedImage: 'example/artex:latest', repository: 'example/artex', manifestDigest: 'sha256:abc' },
            { name: 'postgres', requestedImage: 'postgres:16-alpine', repository: 'postgres', manifestDigest: 'sha256:def' }
        ] }));
    }
    await expect(dialog.getByText('postgres:16-alpine', { exact: true })).toBeVisible();
    await expect(dialog.getByText('example/artex@sha256:abc', { exact: true })).toBeVisible();
    await expect(confirm).toBeEnabled();
    await dialog.getByRole('button', { name: label('common.cancel') }).click();
    expect(mockApi.calls('POST', plans)).toHaveLength(1);
});

test('closing a pending ARTEX review keeps its late response out of the Sentinel review', async ({ page, mockApi }) => {
    const { promise, resolve } = Promise.withResolvers();
    const sentinel = responseFor(entries[1], { driver: 'release', sha256: 'sentinel-checksum', verification: 'declared_checksum' });
    mockApi.respond('POST', plans, ({ body }) => body.catalog_id === 'artex' ? promise : sentinel);
    await visit(page, 'plugin-hub');
    const dialog = page.getByRole('dialog');
    try {
        await reviewButton(page, entries[0]).click();
        await expect(dialog.getByRole('status')).toBeVisible();
        await expect.poll(() => mockApi.calls('POST', plans).length).toBe(1);
        await dialog.getByRole('button', { name: label('common.cancel') }).click();
        await reviewButton(page, entries[1]).click();
        await expect(dialog.getByText('sentinel-checksum (declared_checksum)')).toBeVisible();
    } finally {
        resolve(responseFor(entries[0], { driver: 'container' }));
    }
    await expect.poll(() => mockApi.calls('POST', plans).every(call => call.fulfilled)).toBe(true);
    await expect(dialog.getByText('sentinel-checksum (declared_checksum)')).toBeVisible();
    await dialog.getByRole('button', { name: label('common.cancel') }).click();
    await expect(dialog).toBeHidden();
});

test('failed plan review stays open and can be retried without installing', async ({ page, mockApi }) => {
    mockApi.respond('POST', plans, { status: 422, json: { error: 'plugin_artifact_unavailable' } });
    await visit(page, 'plugin-hub');
    await reviewButton(page, entries[0]).click();
    const dialog = page.getByRole('dialog');
    await expect(dialog.getByText(label('pluginHub.errorArtifactUnavailable'))).toBeVisible();
    await expect(dialog.getByRole('button', { name: label('pluginHub.confirmInstall') })).toBeDisabled();
    const response = responseFor(entries[0], { driver: 'container' });
    response.json.driver_probe = { available: false, code: 'docker_daemon_unavailable' };
    mockApi.respond('POST', plans, response);
    await dialog.getByRole('button', { name: label('common.refresh') }).click();
    await expect(dialog.getByText(label('pluginHub.errorDockerDaemonUnavailable'))).toBeVisible();
    await expect(dialog.getByRole('button', { name: label('pluginHub.driverMissingBtn') })).toBeDisabled();
    expect(mockApi.calls('POST', plans)).toHaveLength(2);
});
