import { useState } from 'react';
import { toastError } from '../../components/ui';
import { useI18n } from '../../lib/i18n';
import { formatDateTime } from '../../lib/format';
import { api, downloadFile } from '../../lib/http';
import { saveMarkdownFile } from '../../lib/save-markdown';

const ROLE_LABELS = { user: 'User', assistant: 'Assistant', system: 'System' };

function formatSummary(conversation, locale) {
    // Older histories contain an internal continuation prompt, already represented in the timeline.
    const messages = (conversation.messages || []).filter(message =>
        !(message.role === 'user' && message.content?.trimStart().startsWith('【用户补充 / 中断后继续】'))
    );
    const lines = [
        `# ${conversation.title?.trim() || 'Untitled Conversation'}`, '',
        `- Conversation ID: \`${conversation.id}\``
    ];
    if (conversation.createdAt) lines.push(`- Created At: ${formatDateTime(conversation.createdAt, locale)}`);
    if (conversation.updatedAt) lines.push(`- Updated At: ${formatDateTime(conversation.updatedAt, locale)}`);
    lines.push(`- Message Count: ${messages.length}`, '', '---', '');
    if (!messages.length) lines.push('_No messages in this conversation._', '');

    for (const [index, message] of messages.entries()) {
        const role = ROLE_LABELS[message.role] || message.role || 'Unknown';
        const time = message.createdAt ? ` (${formatDateTime(message.createdAt, locale)})` : '';
        lines.push(`## ${index + 1}. ${role}${time}`, '', message.content || '_[Empty message]_', '');

        if (message.processDetails?.length) {
            lines.push('### Process Details', '');
            for (const detail of message.processDetails) {
                const type = detail.eventType || 'event';
                const date = detail.createdAt || detail.timestamp;
                const when = date ? ` ${formatDateTime(date, locale)}` : '';
                const description = detail.message ? `: ${detail.message}` : '';
                lines.push(`- \`${type}\`${when}${description}`);
            }
            lines.push('');
        }
        if (message.mcpExecutionIds?.length) lines.push(`- MCP Execution IDs: ${message.mcpExecutionIds.join(', ')}`, '');
        lines.push('---', '');
    }
    return lines.join('\n');
}

async function downloadSummary(id, locale) {
    // The legacy summary includes event messages omitted or truncated on screen.
    const conversation = await api.get(`/conversations/${encodeURIComponent(id)}`, { include_process_details: 1 }, { timeout: 120000 });
    if (conversation?.id !== id) throw new Error();
    const title = conversation.title?.trim().replace(/[\\/:*?"<>|\s]/g, '_').slice(0, 60) || 'conversation';
    const filename = `${title}_${id.slice(0, 8)}_summary.md`;
    saveMarkdownFile(filename, formatSummary(conversation, locale));
}

// Use the same full export for the header and the selected sidebar row.
export function useConversationDownload(id) {
    const { t, lang } = useI18n();
    const [downloading, setDownloading] = useState(false);

    async function download(format) {
        if (!id || downloading) return;
        setDownloading(true);
        try {
            if (format === 'summary') await downloadSummary(id, lang);
            else await downloadFile(`/conversations/${encodeURIComponent(id)}/export`, { query: { format } });
        } catch (error) {
            toastError(error, t('chat.downloadConversationFailed', null, '下载对话失败'));
        } finally {
            setDownloading(false);
        }
    }

    return { downloading, download };
}
