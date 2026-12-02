import { readFile } from 'node:fs/promises';
import { test, expect, visit, label, CONVERSATION, READ_PERMISSIONS, conversationListFixture } from './fixtures.mjs';

test.use({ appPermissions: READ_PERMISSIONS });

test('downloads summary and full Markdown for the chosen sidebar row without switching conversations', async ({ page, mockApi }) => {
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

    const main = await visit(page, 'chat?conversation=' + CONVERSATION.id);
    const row = main.locator('.chat-conv-item').filter({ hasText: other.title });
    const downloadButton = row.getByRole('button', { name: label('contextMenu.downloadMarkdown') });
    for (const mode of ['summary', 'full']) {
        if (mode === 'summary') await downloadButton.click();
        else await row.getByRole('button', { name: new RegExp(other.title) }).click({ button: 'right' });
        const option = label(mode === 'full' ? 'contextMenu.downloadMarkdownFull' : 'contextMenu.downloadMarkdownSummary');
        await expect(page.getByRole('menuitem', { name: option })).toBeVisible();
        expect(mockApi.calls('GET', path)).toHaveLength(mode === 'full' ? 1 : 0);
        const [download] = await Promise.all([
            page.waitForEvent('download'),
            page.getByRole('menuitem', { name: option }).click()
        ]);
        expect(download.suggestedFilename()).toBe(`记录_草稿_12345678_${mode}.md`);
        const text = await readFile(await download.path(), 'utf8');
        for (const part of ['# 记录/草稿', other.id, 'Message Count: 2', '## 1. User', '整理周报', '## 2. Assistant', '周报如下', '读取草稿', 'run-1']) {
            expect(text).toContain(part);
        }
        expect(text).not.toContain('内部提示');
        for (const payload of ['draft.txt', '草稿全文']) {
            if (mode === 'full') expect(text).toContain(payload);
            else expect(text).not.toContain(payload);
        }
        await expect(page).toHaveURL(new RegExp(CONVERSATION.id + '$'));
        await expect(page.getByRole('menuitem', { name: option })).toBeHidden();
    }
    expect(mockApi.calls('GET', path).map(entry => entry.query)).toEqual(['?include_process_details=1', '?include_process_details=1']);
    expect(mockApi.writes()).toEqual([]);
});

test('the narrow sidebar reports a failed download and can retry an empty conversation', async ({ page, mockApi }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    const path = '/api/conversations/' + CONVERSATION.id;
    mockApi.fail('GET', path, '对话读取失败');
    const main = await visit(page, 'chat');
    await main.locator('.chat-header-actions').getByRole('button', { name: label('chat.conversations', '会话') }).click();
    const row = page.locator('.chat-sidebar-inner:visible .chat-conv-item').filter({ hasText: CONVERSATION.title });
    const button = row.getByRole('button', { name: label('contextMenu.downloadMarkdown') });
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
