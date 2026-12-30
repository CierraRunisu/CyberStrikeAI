import { test, expect, ready, label } from './fixtures.mjs';

const PROFILES = [
    { id: 'cyberstrike-deep', name: 'Main', mode: 'deep', is_default: true, filename: 'orchestrator.md' },
    { id: 'web-orch', name: 'Web Orchestrator', mode: 'deep', subagents: ['recon'], is_default: false, filename: 'web-orch.md' },
    { id: 'planner-2', name: 'Planner 2', mode: 'plan_execute', is_default: false, filename: 'planner-2.md' }
];

test('chat unified mode selector lists playbooks inline and activates matching orchestration mode', async ({ page, mockApi }) => {
    mockApi.respond('GET', '/api/multi-agent/profiles', { json: { profiles: PROFILES } });
    mockApi.respond('GET', '/api/agent-loop/tasks', { json: { tasks: [] } });
    mockApi.respond('POST', '/api/multi-agent/stream', {
        contentType: 'text/event-stream; charset=utf-8',
        body: `data: ${JSON.stringify({ type: 'error', message: 'fixture stop', data: {} })}\n\ndata: ${JSON.stringify({ type: 'done', data: {} })}\n\n`
    });
    await page.goto('/static/app/#/chat');
    const main = await ready(page);
    await expect(main.getByRole('combobox', { name: label('agentProfiles.selectAria'), exact: true })).toHaveCount(0);

    const modeSelect = main.getByRole('combobox', { name: label('chat.agentModeSelectAria', '选择对话执行模式') });
    await modeSelect.click();
    await expect(page.getByRole('option').filter({ hasText: 'Planner 2' })).toBeVisible();
    await page.getByRole('option').filter({ hasText: 'Web Orchestrator' }).click();
    await expect(modeSelect).toContainText('Web Orchestrator');

    await main.getByRole('textbox', { name: label('chat.composerLabel', '对话内容'), exact: true }).fill('仅整理 localhost 示例范围');
    await main.getByRole('button', { name: label('chat.send', '发送'), exact: true }).click();
    await expect.poll(() => mockApi.calls('POST', '/api/multi-agent/stream').length).toBe(1);
    expect(mockApi.calls('POST', '/api/multi-agent/stream')[0].body).toMatchObject({ orchestration: 'deep', agentProfile: 'web-orch' });
});
