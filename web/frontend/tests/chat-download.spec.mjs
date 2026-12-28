import { readFile } from 'node:fs/promises';
import { test, expect, visit, label, CONVERSATION, READ_PERMISSIONS, conversationListFixture } from './fixtures.mjs';

test.use({ appPermissions: READ_PERMISSIONS });

function attachment(format, body) {
    return {
        contentType: format === 'md' ? 'text/markdown' : 'application/json',
        headers: { 'content-disposition': `attachment; filename="export.${format}"` },
        body
    };
}

test('downloads summary, full Markdown and JSON for the chosen sidebar row without switching conversations', async ({ page, mockApi }) => {
    const other = { id: '12345678-other', title: '记录/草稿' };
    const path = '/api/conversations/' + other.id;
    mockApi.respond('GET', '/api/conversations', (_, url) => ({ json: conversationListFixture([CONVERSATION, other], url) }));
    mockApi.respond('GET', path, { json: {
        ...other,
        messages: [
            { role: 'user', content: '整理周报' },
            { role: 'user', content: '【用户补充 / 中断后继续】\n内部提示' },
            { role: 'assistant', content: '周报如下', mcpExecutionIds: ['run-1'], processDetails: [
                { eventType: 'progress', message: '读取草稿' },
                { eventType: 'tool_call', data: { argumentsObj: { name: 'draft.txt' } } },
                { eventType: 'tool_result', data: { result: '草稿全文' } }
            ] }
        ]
    } });

    const full = { md: '# 记录/草稿\n\n草稿全文', json: JSON.stringify({ ...other, messages: [] }) };
    mockApi.respond('GET', path + '/export', (_, url) => {
        const format = url.searchParams.get('format');
        return attachment(format, full[format]);
    });

    const main = await visit(page, 'chat?conversation=' + CONVERSATION.id);
    const row = main.locator('.chat-conv-item').filter({ hasText: other.title });
    const downloadButton = row.getByRole('button', { name: label('contextMenu.downloadConversation') });
    for (const [mode, option] of [
        ['summary', label('contextMenu.downloadMarkdownSummary')],
        ['md', label('contextMenu.downloadMarkdownFull')],
        ['json', label('contextMenu.downloadConversationJson')]
    ]) {
        if (mode === 'md') await row.getByRole('button', { name: new RegExp(other.title) }).click({ button: 'right' });
        else await downloadButton.click();
        const menuItem = page.getByRole('menuitem', { name: option, exact: true });
        await expect(menuItem).toBeVisible();
        expect(mockApi.calls('GET', path)).toHaveLength(mode === 'summary' ? 0 : 1);
        expect(mockApi.calls('GET', path + '/export')).toHaveLength(mode === 'json' ? 1 : 0);
        const [download] = await Promise.all([page.waitForEvent('download'), menuItem.click()]);
        const text = await readFile(await download.path(), 'utf8');
        if (mode === 'summary') {
            expect(download.suggestedFilename()).toBe('记录_草稿_12345678_summary.md');
            for (const part of ['# 记录/草稿', other.id, 'Message Count: 2', '## 1. User', '整理周报', '## 2. Assistant', '周报如下', '读取草稿', 'run-1']) {
                expect(text).toContain(part);
            }
            for (const payload of ['内部提示', 'draft.txt', '草稿全文']) expect(text).not.toContain(payload);
        } else {
            expect(download.suggestedFilename()).toBe(`export.${mode}`);
            expect(text).toBe(full[mode]);
        }
        await expect(page).toHaveURL(new RegExp(CONVERSATION.id + '$'));
        await expect(menuItem).toBeHidden();
    }
    expect(mockApi.calls('GET', path).map(entry => entry.query)).toEqual(['?include_process_details=1']);
    expect(mockApi.calls('GET', path + '/export').map(entry => entry.query)).toEqual(['?format=md', '?format=json']);
    expect(mockApi.writes()).toEqual([]);
});

test('the narrow sidebar reports a failed download and can retry an empty conversation', async ({ page, mockApi }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const path = '/api/conversations/' + CONVERSATION.id;
    mockApi.fail('GET', path, '对话读取失败');
    const main = await visit(page, 'chat');
    await expect(main.getByRole('button', { name: label('chat.exportConversation') })).toHaveCount(0);
    await main.locator('.chat-header-actions').getByRole('button', { name: label('chat.conversations', '会话') }).click();
    const row = page.locator('.chat-sidebar-inner:visible .chat-conv-item').filter({ hasText: CONVERSATION.title });
    const button = row.getByRole('button', { name: label('contextMenu.downloadConversation') });
    const summary = page.getByRole('menuitem', { name: label('contextMenu.downloadMarkdownSummary') });
    const downloads = [];
    page.on('download', download => downloads.push(download));
    await button.click();
    await summary.click();
    await expect(page.getByText('对话读取失败', { exact: true })).toBeVisible();
    expect(downloads).toHaveLength(0);

    mockApi.respond('GET', path, { json: { id: CONVERSATION.id, title: '' } });
    await button.click();
    const [download] = await Promise.all([page.waitForEvent('download'), summary.click()]);
    expect(download.suggestedFilename()).toBe('conversation_fixture-_summary.md');
    expect(await readFile(await download.path(), 'utf8')).toContain('_No messages in this conversation._');
});

test('the narrow header retries the active conversation export after a server error', async ({ page, mockApi }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const path = `/api/conversations/${CONVERSATION.id}/export`;
    mockApi.fail('GET', path, '过程详情读取失败');
    const main = await visit(page, 'chat?conversation=' + CONVERSATION.id);
    const button = main.locator('.chat-header-actions').getByRole('button', { name: label('chat.exportConversation') });
    await expect(button).toBeInViewport({ ratio: 1 });
    const downloads = [];
    page.on('download', download => downloads.push(download));
    await button.click();
    await expect(page.getByText('过程详情读取失败', { exact: true })).toBeVisible();
    expect(downloads).toHaveLength(0);

    mockApi.respond('GET', path, attachment('md', '# 完整对话'));
    const [download] = await Promise.all([page.waitForEvent('download'), button.click()]);
    expect(download.suggestedFilename()).toBe('export.md');
    expect(await readFile(await download.path(), 'utf8')).toBe('# 完整对话');
    expect(mockApi.calls('GET', path).map(entry => entry.query)).toEqual(['?format=md', '?format=md']);
    expect(mockApi.writes()).toEqual([]);
});
