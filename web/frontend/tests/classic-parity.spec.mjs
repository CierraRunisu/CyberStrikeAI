import { readFile } from 'node:fs/promises';
import { read, utils, write } from 'xlsx';
import { test, expect, visit, label, UI_PERMISSIONS, CONVERSATION, VULNERABILITY } from './fixtures.mjs';

test.use({ appPermissions: [...UI_PERMISSIONS, 'files:write', 'asset:write', 'knowledge:write', 'attackchain:read', 'tasks:write', 'workflow:write'] });

async function downloaded(page, activate) {
    const [download] = await Promise.all([page.waitForEvent('download'), activate()]);
    return { name: download.suggestedFilename(), data: await readFile(await download.path()) };
}

test('chat shortcuts and vulnerability downloads keep the row and precise filters', async ({ page, mockApi }) => {
    const main = await visit(page, 'chat');
    await main.locator('.chat-conv-main').click({ button: 'right' });
    await page.getByRole('menuitem', { name: label('contextMenu.viewVulnerabilities') }).click();
    await expect.poll(() => mockApi.calls('GET', '/api/vulnerabilities').at(-1)?.query).toContain('conversation_id=' + CONVERSATION.id);
    await visit(page, 'vulnerabilities?task_id=one-task');
    await expect.poll(() => mockApi.calls('GET', '/api/vulnerabilities').at(-1)?.query).toContain('task_id=one-task');
    const path = '/api/vulnerabilities/' + VULNERABILITY.id + '/download';
    mockApi.respond('GET', path, (_, url) => {
        const format = url.searchParams.get('format');
        return { body: 'report of ' + VULNERABILITY.id, headers: { 'content-disposition': 'attachment; filename="report.' + format + '"' } };
    });
    for (const [format, key] of [['md', 'markdown'], ['docx', 'word']]) {
        await page.getByRole('row').filter({ hasText: VULNERABILITY.title }).getByRole('button', { name: /下载/ }).click();
        const file = await downloaded(page, () => page.getByRole('menuitem', { name: label('vulnerabilityDownload.' + key) }).click());
        expect(file.name).toBe('report.' + format);
        expect(file.data.toString()).toContain(VULNERABILITY.id);
    }
});

test('knowledge refresh scans and a full rebuild uses query mode', async ({ page, mockApi }) => {
    mockApi.respond('POST', '/api/knowledge/scan', { json: { items_to_index: 1 } });
    mockApi.respond('POST', '/api/knowledge/index', { json: { mode: 'full' } });
    const main = await visit(page, 'knowledge-management');
    await main.getByRole('button', { name: /刷新/ }).first().click();
    await expect.poll(() => mockApi.calls('POST', '/api/knowledge/scan').length).toBe(1);
    await main.getByRole('button', { name: '全量重建' }).click();
    await expect.poll(() => mockApi.calls('POST', '/api/knowledge/index')[0]?.query).toBe('?mode=full');
});

test('edits and renames an uploaded note and returns to its conversation', async ({ page, mockApi }) => {
    const item = { name: 'note.txt', relativePath: 'manual/note.txt', conversationId: CONVERSATION.id, source: 'upload' };
    mockApi.respond('GET', '/api/chat-uploads', () => ({ json: { files: [item], total: 1 } }));
    mockApi.respond('GET', '/api/chat-uploads/content', { json: { content: 'original' } });
    mockApi.respond('PUT', '/api/chat-uploads/content', { json: { ok: true } });
    mockApi.respond('PUT', '/api/chat-uploads/rename', entry => {
        item.name = entry.body.newName;
        item.relativePath = 'manual/' + item.name;
        return { json: { relativePath: item.relativePath } };
    });
    const main = await visit(page, 'chat-files');
    const row = main.getByRole('row').filter({ hasText: 'note.txt' });
    await row.getByRole('button', { name: '编辑', exact: true }).click();
    const editor = page.getByRole('textbox', { name: '编辑文件' });
    await expect(editor).toHaveValue('original');
    await editor.fill('updated');
    await page.getByRole('button', { name: '保存', exact: true }).click();
    await expect.poll(() => mockApi.calls('PUT', '/api/chat-uploads/content')[0]?.body).toEqual({ path: 'manual/note.txt', content: 'updated' });
    await row.getByRole('button', { name: '重命名', exact: true }).click();
    await page.getByRole('textbox', { name: '新文件名' }).fill('updated.txt');
    await page.locator('.semi-sidesheet:visible').getByRole('button', { name: '保存', exact: true }).click();
    await main.getByRole('row').filter({ hasText: 'updated.txt' }).getByRole('link', { name: '打开对话' }).click();
    await expect(page).toHaveURL(new RegExp(CONVERSATION.id + '$'));
});

test('asset Excel files round trip through the import preview and workbook downloads', async ({ page, mockApi }) => {
    mockApi.respond('GET', '/api/assets', { json: { assets: [{ id: 'one', target: 'example.org', host: 'example.org' }], total: 1 } });
    const main = await visit(page, 'asset-library');
    const exported = await downloaded(page, () => main.getByRole('button', { name: label('assets.exportXlsx') }).click());
    const book = read(exported.data);
    expect(utils.sheet_to_csv(book.Sheets.Assets)).toContain('example.org');
    await main.getByRole('button', { name: /批量导入/ }).click();
    const template = await downloaded(page, () => page.getByRole('button', { name: label('assets.downloadXlsx') }).click());
    const filled = read(template.data);
    expect(filled.SheetNames).toHaveLength(2);
    utils.sheet_add_aoa(filled.Sheets.Assets, [['example.org']], { origin: 'A2' });
    await page.locator('input[type=file]').setInputFiles({ name: 'items.xlsx', mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', buffer: write(filled, { type: 'buffer', bookType: 'xlsx' }) });
    await expect(page.locator('.semi-sidesheet:visible').getByText('example.org', { exact: true }).first()).toBeVisible();
});

test('saved asset views survive reload and restore classic named filters', async ({ page, mockApi }) => {
    await page.addInitScript(() => {
        if (!localStorage.getItem('cyberstrike.asset_saved_views')) localStorage.setItem('cyberstrike.asset_saved_views',
            JSON.stringify([{ name: '旧视图', values: { 'asset-search': 'archived-note', 'asset-country-filter': 'CN' } }]));
    });
    const main = await visit(page, 'asset-library');
    await main.getByRole('combobox', { name: label('assets.savedViews') }).click();
    await page.getByRole('option', { name: '旧视图' }).click();
    await expect.poll(() => mockApi.calls('GET', '/api/assets').some(req => req.query.includes('country=CN') && req.query.includes('q=archived-note'))).toBe(true);
    await main.getByRole('button', { name: label('assets.saveCurrentView') }).click();
    await page.locator('.semi-sidesheet').getByRole('textbox').fill('本周');
    await page.locator('.semi-sidesheet').getByRole('button', { name: /确定|确认|保存/ }).click();
    await page.reload();
    await main.getByRole('combobox', { name: label('assets.savedViews') }).click();
    await page.getByRole('option', { name: '本周' }).click();
    await main.getByRole('button', { name: label('assets.deleteView') }).click();
    expect(await page.evaluate(() => JSON.parse(localStorage.getItem('cyberstrike.asset_saved_views')).map(view => view.name))).toEqual(['旧视图']);
});

test('exports the current fixture result page in CSV, JSON and XLSX', async ({ page, mockApi }) => {
    const result = { provider: 'fofa', query: 'sample', fields: ['host', 'title'], results: [{ host: 'example.org', title: '样例,含逗号' }], page: 1, size: 10, total: 1 };
    mockApi.respond('POST', '/api/fofa/search', { json: result });
    const main = await visit(page, 'info-collect');
    await main.locator('textarea.info-collect-query, .info-collect-query textarea').fill('sample');
    await main.getByRole('button', { name: new RegExp(label('infoCollectPage.confirm') + '$') }).click();
    await expect(main.getByText('样例,含逗号', { exact: true }).first()).toBeVisible();
    for (const [fmt, key] of [['csv','Csv'], ['json','Json'], ['xlsx','Xlsx']]) {
        const file = await downloaded(page, () => main.getByRole('button', { name: label('infoCollectPage.export' + key + 'Title') }).click());
        if (fmt === 'csv') expect(file.data.toString()).toContain('"样例,含逗号"');
        if (fmt === 'json') expect(JSON.parse(file.data.toString()).results).toEqual(result.results);
        if (fmt === 'xlsx') expect(utils.sheet_to_json(read(file.data).Sheets.Results)).toEqual(result.results);
    }
});

test('account settings save severity and issue a receive-only binding code on request', async ({ page, mockApi }) => {
    mockApi.respond('GET', '/api/auth/robot-bindings', { json: { bindings: [] } });
    mockApi.respond('GET', '/api/vulnerability-alerts/subscription', { json: { delivery_ready: false, subscription: { enabled: false, min_severity: 'high' } } });
    mockApi.respond('PUT', '/api/vulnerability-alerts/subscription', req => ({ json: req.body }));
    mockApi.respond('POST', '/api/auth/robot-binding-code', { json: { code: 'DEMO-CODE', expires_at: '2026-12-02T00:00:00Z' } });
    await visit(page, 'chat');
    await page.locator('.cs-user-trigger').click();
    await page.getByRole('menuitem', { name: label('vulnerabilityPage.alertTitle') }).click();
    const sheet = page.locator('.semi-sidesheet:visible');
    await sheet.getByRole('switch').click();
    await expect.poll(() => mockApi.calls('PUT', '/api/vulnerability-alerts/subscription')[0]?.body).toEqual({ enabled: true, min_severity: 'high' });
    expect(mockApi.calls('POST', '/api/auth/robot-binding-code')).toHaveLength(0);
    await sheet.getByRole('button', { name: label('vulnerabilityPage.alertBindAction') }).click();
    await expect(sheet.getByText(/DEMO-CODE/)).toBeVisible();
    expect(mockApi.calls('POST', '/api/auth/robot-binding-code')[0].query).toBe('?purpose=alerts');
});

test('an existing queue can stop future scheduled runs without starting or pausing a task', async ({ page, mockApi }) => {
    let queue = { id: 'sample', title: '示例队列', tasks: [], scheduleMode: 'cron', scheduleEnabled: true, status: 'pending' };
    mockApi.respond('GET', '/api/batch-tasks/sample', () => ({ json: { queue } }));
    mockApi.respond('PUT', '/api/batch-tasks/sample/schedule-enabled', entry => {
        queue = { ...queue, ...entry.body };
        return { json: { queue } };
    });
    await visit(page, 'tasks?id=sample');
    const button = page.getByRole('button', { name: '关闭定时调度' });
    await button.click();
    await expect(button).toHaveCount(0);
    expect(mockApi.writes().map(req => req.body)).toEqual([{ scheduleEnabled: false }]);
});

test('workflow canvas edits only node positions and saves them with existing metadata', async ({ page, mockApi }) => {
    const graph = { nodes: [
        { id: 'a', type: 'start', label: '开始', position: { x: 80, y: 100 } },
        { id: 'b', type: 'output', label: '摘要', position: { x: 320, y: 100 } }
    ], edges: [{ id: 'arrow', source: 'a', target: 'b' }], config: { note: 'original' } };
    const record = { id: 'summary', name: '报告格式', description: '测试', graph_json: JSON.stringify(graph), enabled: false };
    mockApi.respond('GET', '/api/workflows', { json: { workflows: [record] } });
    mockApi.respond('GET', '/api/workflows/summary', { json: { workflow: record } });
    mockApi.respond('PUT', '/api/workflows/summary', { json: { workflow: record } });
    const main = await visit(page, 'workflows');
    await main.getByRole('row').filter({ hasText: record.name }).getByRole('button', { name: /编辑/ }).click();
    const sheet = page.locator('.semi-sidesheet:visible');
    await sheet.getByRole('button', { name: label('workflows.autoLayout') }).click();
    const editor = sheet.locator('textarea.workflow-graph-input, .workflow-graph-input textarea');
    const firstPosition = async () => JSON.parse(await editor.inputValue()).nodes[0].position;
    await expect.poll(firstPosition).not.toEqual(graph.nodes[0].position);
    const arranged = await firstPosition();
    const node = sheet.getByRole('img', { name: '关系图' }).locator('g').first();
    const bounds = await node.boundingBox();
    await page.mouse.move(bounds.x + 30, bounds.y + 30);
    await page.mouse.down();
    await page.mouse.move(bounds.x + 50, bounds.y + 40, { steps: 3 });
    await page.mouse.up();
    await expect.poll(firstPosition).not.toEqual(arranged);
    const current = JSON.parse(await editor.inputValue());
    expect(current.nodes[0].position).not.toEqual(graph.nodes[0].position);
    await sheet.getByRole('button', { name: /保存/ }).click();
    await expect.poll(() => mockApi.calls('PUT', '/api/workflows/summary')[0]?.body.graph).toEqual(current);
    expect(current.edges).toEqual(graph.edges);
    expect(current.config).toEqual(graph.config);
});

test('a reviewed conversation graph exports valid SVG and PNG', async ({ page, mockApi }) => {
    mockApi.respond('GET', '/api/attack-chain/' + CONVERSATION.id, { json: {
        nodes: [{ id: 'a', type: 'record', label: '起点' }, { id: 'b', type: 'note', label: '记录' }],
        edges: [{ id: 'ab', source: 'a', target: 'b' }]
    } });
    const main = await visit(page, 'chat');
    await main.locator('.chat-conv-main').click({ button: 'right' });
    await page.getByRole('menuitem', { name: label('contextMenu.viewAttackChain') }).click();
    const svg = await downloaded(page, () => page.getByRole('button', { name: 'SVG', exact: true }).click());
    expect(svg.data.toString()).toContain('起点');
    const png = await downloaded(page, () => page.getByRole('button', { name: 'PNG', exact: true }).click());
    expect(png.data.subarray(0, 8).toString('hex')).toBe('89504e470d0a1a0a');
});
