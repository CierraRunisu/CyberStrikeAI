import { test, expect, ready, PROJECT, STAMP, UI_PERMISSIONS } from './fixtures.mjs';

const path = `/api/projects/${PROJECT.id}/knowledge`;
const url = `/static/app/#/projects?id=${PROJECT.id}&tab=knowledge`;
const category = '项目手册';
const docs = Array.from({ length: 11 }, (_, i) => ({
    id: `doc-${i}`, title: i ? `交付清单 ${i}` : '项目联系人', category, updated_at: STAMP,
    preview: i ? '请在周五前确认收件人。' : '示例联系人 <b>文字</b>',
    missing: false, truncated: false, total_runes: 12
}));
function fixture(mockApi, overrides = {}) {
    let state = {
        enabled: true, can_edit: true, version: 0, categories: [], pinned_items: [],
        preview_runes: 0, preview_limit: 4096, max_categories: 32, max_pinned_items: 16,
        ...overrides
    };
    mockApi.respond('GET', path, () => ({ json: state }));
    mockApi.respond('PUT', path, ({ body }) => {
        if (body.version !== state.version) return { status: 409, json: { error: '版本冲突' } };
        state = {
            ...state, version: state.version + 1,
            categories: body.categories.map(name => ({ category: name, count: docs.length })),
            pinned_items: body.pinned_item_ids.map(id => docs.find(doc => doc.id === id)),
            preview_runes: body.pinned_item_ids.length * 12
        };
        return { json: state };
    });
    mockApi.respond('GET', '/api/knowledge/categories', { json: { categories: [category, '其他资料'] } });
    mockApi.respond('GET', '/api/knowledge/items', (_, url) => {
        const q = url.searchParams;
        const from = Number(q.get('offset'));
        const items = docs.filter(doc => doc.title.includes(q.get('search') || ''));
        return { json: { items: items.slice(from, from + Number(q.get('limit'))), total: items.length } };
    });
    mockApi.respond('GET', '/api/knowledge/items/doc-0', {
        json: { ...docs[0], content: '联系人全文 <i>按纯文本显示</i>', updatedAt: STAMP }
    });
}

const button = (root, name) => root.getByRole('button', { name, exact: true });
async function open(page) {
    await page.goto(url);
    const main = await ready(page);
    await expect(main.getByRole('tab', { name: '项目知识' })).toHaveAttribute('aria-selected', 'true');
    return main.locator('.project-knowledge');
}

test('links a category, pins across pages, reorders and unlinks without changing the library', async ({ page, mockApi }) => {
    fixture(mockApi);
    const panel = await open(page);
    await button(panel, '关联目录').click();
    const picker = page.locator('.project-knowledge-picker');
    await picker.locator('.project-knowledge-controls .semi-select').click();
    await page.locator('.semi-select-option').filter({ hasText: category }).click();
    await button(picker, '关联此目录').click();
    await button(picker, '置顶').first().click();
    await picker.locator('.semi-page-item').filter({ hasText: /^2$/ }).click();
    await expect(picker.getByText('交付清单 10', { exact: true })).toBeVisible();
    await button(picker, '置顶').click();
    await button(picker, '保存更改').click();
    const pins = panel.locator('.project-knowledge-pin');
    await expect(pins).toHaveCount(2);
    expect(mockApi.calls('PUT', path)[0].body).toEqual({
        version: 0, categories: [category], pinned_item_ids: ['doc-0', 'doc-10']
    });
    await expect(pins.first()).toContainText(docs[0].preview);
    await expect(pins.first().locator('pre b')).toHaveCount(0);
    await expect(panel).toContainText('24 / 4096');
    await expect(panel).toContainText('11 篇文档');
    await button(pins.last(), '上移').click();
    await expect(pins.first()).toContainText('交付清单 10');
    await page.reload();
    await expect(pins.last()).toContainText('项目联系人');
    await button(pins.last(), '查看原文').click();
    await expect(page.getByText('联系人全文 <i>按纯文本显示</i>')).toBeVisible();
    await page.keyboard.press('Escape');
    await button(pins.first(), '取消置顶').click();
    await expect(pins).toHaveCount(1);
    await button(panel, '解除关联').click();
    await expect(panel.locator('.project-knowledge-folder')).toHaveCount(0);
    expect(mockApi.writes().map(r => r.path)).toEqual([path, path, path, path]);
    expect(mockApi.writes().at(-1).body).toEqual({ version: 3, categories: [], pinned_item_ids: ['doc-0'] });
    expect(mockApi.calls('GET', '/api/knowledge/items').some(r => {
        const params = new URLSearchParams(r.query);
        return params.get('category') === category && params.get('limit') === '10' &&
            params.get('offset') === '10' && params.get('categoryPage') === 'false';
    })).toBe(true);
});

test('read-only project browses a linked category with server-side search', async ({ page, mockApi }) => {
    fixture(mockApi, { can_edit: false, categories: [{ category, count: docs.length }], pinned_items: [docs[0]] });
    const panel = await open(page);
    await expect(button(panel, '置顶文档')).toHaveCount(0);
    await button(panel, '浏览目录').click();
    const picker = page.locator('.project-knowledge-picker');
    await picker.getByPlaceholder('搜索标题或内容').fill('联系人');
    await expect(picker.getByText('交付清单 1', { exact: true })).toHaveCount(0);
    await expect(picker.getByText('项目联系人')).toBeVisible();
    await expect.poll(() => new URLSearchParams(mockApi.calls('GET', '/api/knowledge/items').at(-1)?.query).get('search')).toBe('联系人');
    await expect(button(picker, '置顶')).toHaveCount(0);
    expect(mockApi.writes()).toHaveLength(0);
});

test('conflict refreshes stale references without retrying a write', async ({ page, mockApi }) => {
    fixture(mockApi, { pinned_items: [{ id: 'missing', missing: true }] });
    mockApi.respond('PUT', path, { status: 409, json: { error: '冲突' } });
    const panel = await open(page);
    await expect(panel.getByText('来源已失效')).toBeVisible();
    await button(panel, '取消置顶').click();
    await expect(panel.getByText(/项目已更新或归档/)).toBeVisible();
    fixture(mockApi, { version: 2, pinned_items: [docs[0]] });
    await button(panel, '刷新').first().click();
    await expect(panel.locator('.project-knowledge-pin')).toContainText('项目联系人');
    expect(mockApi.writes()).toHaveLength(1);
});

test('disabled library does not fetch documents', async ({ page, mockApi }) => {
    mockApi.respond('GET', path, { json: { enabled: false } });
    const panel = await open(page);
    await expect(panel.getByText(/知识库功能未启用/)).toBeVisible();
    await expect(button(panel, '关联目录')).toHaveCount(0);
    expect(mockApi.calls('GET', '/api/knowledge/items')).toHaveLength(0);
});

test('archived project keeps the latest previews readable with no edit controls', async ({ page, mockApi }) => {
    mockApi.respond('GET', `/api/projects/${PROJECT.id}`, { json: { ...PROJECT, status: 'archived' } });
    fixture(mockApi, { pinned_items: [{ ...docs[0], truncated: true }] });
    const panel = await open(page);
    await expect(panel.getByText(/项目已归档/)).toBeVisible();
    await expect(panel.getByText(/已达到预览上限/)).toBeVisible();
    await expect(button(panel, '取消置顶')).toHaveCount(0);
    await expect(button(panel, '查看原文')).toBeVisible();
    fixture(mockApi, { pinned_items: [docs[1]] });
    await page.locator('.project-detail-head button').filter({ has: page.locator('.semi-icon-refresh') }).click();
    await expect(panel.locator('.project-knowledge-pin')).toContainText(docs[1].title);
    expect(mockApi.writes()).toHaveLength(0);
});

test.describe('without knowledge read', () => {
    test.use({ appPermissions: UI_PERMISSIONS.filter(key => key !== 'knowledge:read') });
    test('hides the tab and never requests project previews', async ({ page, mockApi }) => {
        await page.goto(url.replace('tab=knowledge', 'tab=scope'));
        const main = await ready(page);
        await expect(main.getByRole('tab', { name: '项目知识' })).toHaveCount(0);
        expect(mockApi.calls('GET', path)).toHaveLength(0);
    });
});
