import { test, expect, ready, PROJECT, UI_PERMISSIONS } from './fixtures.mjs';

test.describe('permanent project deletion', () => {
    test.use({ appPermissions: [...UI_PERMISSIONS, 'project:delete'] });

    for (const entry of ['settings', 'vulnerabilities']) {
        test(`cancel and then confirm from ${entry}`, async ({ page, mockApi }) => {
            const path = `/api/projects/${PROJECT.id}`;
            let deleted = false;
            mockApi.respond('DELETE', path, () => {
                deleted = true;
                return { json: { success: true } };
            });
            mockApi.respond('GET', '/api/projects', () => ({
                json: { projects: deleted ? [] : [PROJECT], total: deleted ? 0 : 1 }
            }));
            await page.goto(entry === 'settings'
                ? `/static/app/#/projects?id=${PROJECT.id}&tab=settings`
                : `/static/app/#/vulnerabilities?project_id=${PROJECT.id}`);
            const main = await ready(page);
            const remove = main.getByRole('button', { name: '删除项目', exact: true });
            await remove.click();
            await expect(page.getByText(`永久删除「${PROJECT.name}」`, { exact: false })).toBeVisible();
            await page.getByRole('button', { name: '取消', exact: true }).click();
            expect(mockApi.calls('DELETE', path)).toHaveLength(0);
            await remove.click();
            await page.getByRole('button', { name: '永久删除', exact: true }).click();
            await expect.poll(() => mockApi.calls('DELETE', path).length).toBe(1);
            await expect(page).not.toHaveURL(new RegExp(PROJECT.id));
            await expect(remove).toHaveCount(0);
        });
    }
});

test('finding write permission does not expose permanent project deletion', async ({ page }) => {
    await page.goto(`/static/app/#/vulnerabilities?project_id=${PROJECT.id}`);
    const main = await ready(page);
    await expect(main.getByRole('button', { name: '删除项目', exact: true })).toHaveCount(0);
});

test.describe('unbound filter guard', () => {
    test.use({ appPermissions: [...UI_PERMISSIONS, 'project:delete'] });

    test('unbound project sentinel does not expose delete button', async ({ page }) => {
        await page.goto('/static/app/#/vulnerabilities?project_id=__none__');
        const main = await ready(page);
        await expect(main.getByRole('button', { name: '删除项目', exact: true })).toHaveCount(0);
    });
});
