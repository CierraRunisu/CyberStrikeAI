import { useMemo, useState } from 'react';
import { Banner, Button, Input, InputNumber, Modal, Select, Space, Table, Tag, TextArea, Typography } from '@douyinfe/semi-ui';
import { IconCopy, IconDelete, IconPlus, IconStop } from '@douyinfe/semi-icons';
import { api } from '../../lib/http';
import { formatDateTime } from '../../lib/format';
import { useAuth } from '../../lib/auth';
import { useT } from '../../lib/i18n';
import { useResource } from '../../components/hooks';
import { ErrorBanner, SectionCard, confirmAction, toastError, toastSuccess } from '../../components/ui';

const { Text } = Typography;

const CANDIDATE_SCOPES = [
    'mcp:execute',
    'assessments:read',
    'assessments:write',
    'vulnerability:read',
    'vulnerability:write',
    'monitor:read',
    'project:read',
    'asset:read',
    'agent:execute'
];

export default function McpTokensPanel({ refreshKey = 0 }) {
    const t = useT();
    const { hasPermission } = useAuth();
    const canRead = hasPermission('mcp:read');
    const canWrite = hasPermission('mcp:write') && hasPermission('mcp:execute');

    const availableScopeOptions = useMemo(
        () => CANDIDATE_SCOPES.filter(sc => hasPermission(sc)).map(v => ({ value: v, label: v })),
        [hasPermission]
    );

    const tokensRes = useResource(() => api.get('/mcp-tokens'), [refreshKey, canRead], { skip: !canRead });
    const auditRes = useResource(() => api.get('/mcp-tokens/audit', { limit: 20 }), [refreshKey, canRead], { skip: !canRead });
    const projectsRes = useResource(() => api.get('/projects', { limit: 200 }), [canRead], { skip: !canRead || !hasPermission('project:read') });

    const [createOpen, setCreateOpen] = useState(false);
    const [creating, setCreating] = useState(false);
    const [issuedToken, setIssuedToken] = useState('');
    const [draft, setDraft] = useState({
        name: '',
        scopes: ['mcp:execute', 'assessments:read', 'vulnerability:read', 'monitor:read'],
        allowed_project_ids: [],
        allowed_cidrs_text: '',
        max_tasks: 0,
        expires_in_days: 30
    });

    if (!canRead) return null;

    const tokens = Array.isArray(tokensRes.data?.tokens) ? tokensRes.data.tokens : [];
    const auditEvents = Array.isArray(auditRes.data?.items) ? auditRes.data.items : [];
    const projectOptions = (Array.isArray(projectsRes.data?.projects) ? projectsRes.data.projects : [])
        .map(p => ({ value: p.id, label: p.name || p.id }));

    const handleCreate = async () => {
        if (!draft.name.trim()) return;
        setCreating(true);
        try {
            const cidrs = draft.allowed_cidrs_text
                .split(/[\n,]+/)
                .map(s => s.trim())
                .filter(Boolean);
            const validScopes = draft.scopes.filter(sc => hasPermission(sc));
            const res = await api.post('/mcp-tokens', {
                name: draft.name.trim(),
                scopes: validScopes,
                allowed_project_ids: draft.allowed_project_ids,
                allowed_cidrs: cidrs,
                max_tasks: Number(draft.max_tasks) || 0,
                expires_in_days: Number(draft.expires_in_days) || 0
            });
            setIssuedToken(res?.raw_token || '');
            setCreateOpen(false);
            setDraft(prev => ({ ...prev, name: '', allowed_cidrs_text: '' }));
            toastSuccess(t('mcpTokens.createdToast'));
            await tokensRes.reload();
            void auditRes.reload({ silent: true });
        } catch (err) {
            toastError(err, t('mcpTokens.createFailed'));
        } finally {
            setCreating(false);
        }
    };

    const revokeToken = record => {
        confirmAction({
            title: t('mcpTokens.revokeConfirmTitle'),
            content: t('mcpTokens.revokeConfirmDesc', { name: record.name }),
            okText: t('mcpTokens.revokeBtn'),
            onOk: async () => {
                try {
                    await api.post(`/mcp-tokens/${encodeURIComponent(record.id)}/revoke`);
                    toastSuccess(t('mcpTokens.revokedToast'));
                    await tokensRes.reload();
                    void auditRes.reload({ silent: true });
                } catch (err) {
                    toastError(err, t('mcpTokens.revokeFailed'));
                }
            }
        });
    };

    const deleteToken = record => {
        confirmAction({
            title: t('mcpTokens.deleteConfirmTitle'),
            content: t('mcpTokens.deleteConfirmDesc', { name: record.name }),
            okText: t('common.delete'),
            onOk: async () => {
                try {
                    await api.del(`/mcp-tokens/${encodeURIComponent(record.id)}`);
                    toastSuccess(t('mcpTokens.deletedToast'));
                    await tokensRes.reload();
                } catch (err) {
                    toastError(err, t('mcpTokens.deleteFailed'));
                }
            }
        });
    };

    const copyIssued = async () => {
        if (!issuedToken) return;
        try {
            await navigator.clipboard.writeText(issuedToken);
            toastSuccess(t('common.copied'));
        } catch {
            /* clipboard unavailable */
        }
    };

    const columns = [
        {
            title: t('mcpTokens.colName'),
            dataIndex: 'name',
            width: 190,
            render: (v, r) => (
                <div>
                    <Text strong>{v}</Text>
                    <div><Text type="tertiary" size="small">{r.token_prefix}…</Text></div>
                </div>
            )
        },
        {
            title: t('mcpTokens.colStatus'),
            key: 'status',
            width: 110,
            render: (_, r) => {
                const expired = r.expires_at && new Date(r.expires_at).getTime() <= Date.now();
                if (r.revoked_at) return <Tag size="small" color="red">{t('mcpTokens.statusRevoked')}</Tag>;
                if (expired) return <Tag size="small" color="amber">{t('mcpTokens.statusExpired')}</Tag>;
                return <Tag size="small" color="green">{t('mcpTokens.statusActive')}</Tag>;
            }
        },
        {
            title: t('mcpTokens.colScopes'),
            dataIndex: 'scopes',
            render: list => (
                <Space wrap spacing={4}>
                    {(Array.isArray(list) ? list : []).map(s => <Tag key={s} size="small" color="blue">{s}</Tag>)}
                </Space>
            )
        },
        {
            title: t('mcpTokens.colRestrictions'),
            key: 'restrictions',
            width: 230,
            render: (_, r) => (
                <Space wrap spacing={4}>
                    <Tag size="small" color="cyan">
                        {r.allowed_project_ids?.length
                            ? t('mcpTokens.projectsScoped', { count: r.allowed_project_ids.length })
                            : t('mcpTokens.projectsAll')}
                    </Tag>
                    {r.allowed_cidrs?.length > 0 && (
                        <Tag size="small" color="purple">CIDR ×{r.allowed_cidrs.length}</Tag>
                    )}
                    <Tag size="small" color="grey">
                        {r.max_tasks > 0
                            ? `${r.tasks_created || 0}/${r.max_tasks}`
                            : t('mcpTokens.unlimitedTasks')}
                    </Tag>
                </Space>
            )
        },
        {
            title: t('mcpTokens.colLastUsed'),
            dataIndex: 'last_used_at',
            width: 190,
            render: (v, r) => (v ? `${formatDateTime(v)}${r.last_used_ip ? ` (${r.last_used_ip})` : ''}` : '—')
        },
        {
            title: t('mcpTokens.colExpires'),
            dataIndex: 'expires_at',
            width: 170,
            render: v => (v ? formatDateTime(v) : t('mcpTokens.neverExpires'))
        },
        ...(hasPermission('mcp:write') ? [{
            title: t('mcpTokens.colActions'),
            key: 'actions',
            width: 160,
            render: (_, r) => (
                <Space>
                    {!r.revoked_at && (
                        <Button size="small" type="warning" icon={<IconStop />} onClick={() => revokeToken(r)}>
                            {t('mcpTokens.revokeBtn')}
                        </Button>
                    )}
                    <Button size="small" type="danger" theme="borderless" icon={<IconDelete />} onClick={() => deleteToken(r)} />
                </Space>
            )
        }] : [])
    ];

    const auditColumns = [
        { title: t('mcpTokens.auditTime'), dataIndex: 'created_at', width: 175, render: v => formatDateTime(v) },
        { title: t('mcpTokens.auditToken'), dataIndex: 'token_name', width: 150, render: (v, r) => v || (r.token_id ? `${String(r.token_id).slice(0, 8)}…` : '—') },
        {
            title: t('mcpTokens.auditAction'),
            key: 'action',
            width: 210,
            render: (_, r) => [r.rpc_method, r.tool_name].filter(Boolean).join(' · ') || '—'
        },
        {
            title: t('mcpTokens.auditOutcome'),
            dataIndex: 'allowed',
            width: 110,
            render: v => (
                <Tag size="small" color={v ? 'green' : 'red'}>
                    {v ? t('mcpTokens.outcomeAllowed') : t('mcpTokens.outcomeDenied')}
                </Tag>
            )
        },
        { title: 'IP', dataIndex: 'client_ip', width: 130 },
        { title: t('mcpTokens.auditDetail'), dataIndex: 'deny_reason', render: v => v || '—' }
    ];

    return (
        <SectionCard
            title={t('mcpTokens.sectionTitle')}
            description={t('mcpTokens.sectionDesc')}
            extra={canWrite ? (
                <Button theme="solid" type="primary" icon={<IconPlus />} onClick={() => setCreateOpen(true)}>
                    {t('mcpTokens.createBtn')}
                </Button>
            ) : null}
        >
            {issuedToken && (
                <Banner
                    type="warning"
                    bordered
                    style={{ marginBottom: 16 }}
                    onClose={() => setIssuedToken('')}
                    description={(
                        <Space wrap style={{ justifyContent: 'space-between', width: '100%' }}>
                            <div>
                                <Text strong>{t('mcpTokens.oneTimeBanner')}</Text>
                                <div style={{ marginTop: 4, fontFamily: 'monospace', wordBreak: 'break-all' }}>{issuedToken}</div>
                            </div>
                            <Button size="small" icon={<IconCopy />} onClick={copyIssued}>
                                {t('common.copy')}
                            </Button>
                        </Space>
                    )}
                />
            )}

            <ErrorBanner error={tokensRes.error} onRetry={() => tokensRes.reload()} />

            <Table
                size="small"
                rowKey="id"
                loading={tokensRes.loading}
                pagination={false}
                scroll={{ x: 960 }}
                dataSource={tokens}
                columns={columns}
                empty={t('mcpTokens.emptyTokens')}
            />

            {auditEvents.length > 0 && (
                <div style={{ marginTop: 20 }}>
                    <Text strong style={{ display: 'block', marginBottom: 8 }}>{t('mcpTokens.auditTitle')}</Text>
                    <Table
                        size="small"
                        rowKey="id"
                        loading={auditRes.loading}
                        pagination={false}
                        scroll={{ x: 860 }}
                        dataSource={auditEvents}
                        columns={auditColumns}
                    />
                </div>
            )}

            <Modal
                visible={createOpen}
                title={t('mcpTokens.createModalTitle')}
                onCancel={() => !creating && setCreateOpen(false)}
                onOk={handleCreate}
                confirmLoading={creating}
                okButtonProps={{ disabled: !draft.name.trim() || draft.scopes.length === 0 }}
                width={560}
            >
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                    <label>
                        <Text strong>{t('mcpTokens.fieldName')}</Text>
                        <Input
                            style={{ marginTop: 4 }}
                            value={draft.name}
                            onChange={v => setDraft(prev => ({ ...prev, name: v }))}
                            placeholder={t('mcpTokens.fieldNamePlaceholder')}
                        />
                    </label>
                    <label>
                        <Text strong>{t('mcpTokens.fieldScopes')}</Text>
                        <Select
                            multiple
                            style={{ width: '100%', marginTop: 4 }}
                            value={draft.scopes}
                            optionList={availableScopeOptions}
                            onChange={v => setDraft(prev => ({ ...prev, scopes: Array.isArray(v) ? v : [] }))}
                        />
                    </label>
                    {projectOptions.length > 0 && (
                        <label>
                            <Text strong>{t('mcpTokens.fieldProjects')}</Text>
                            <Select
                                multiple
                                filter
                                style={{ width: '100%', marginTop: 4 }}
                                value={draft.allowed_project_ids}
                                optionList={projectOptions}
                                placeholder={t('mcpTokens.fieldProjectsPlaceholder')}
                                onChange={v => setDraft(prev => ({ ...prev, allowed_project_ids: Array.isArray(v) ? v : [] }))}
                            />
                        </label>
                    )}
                    <label>
                        <Text strong>{t('mcpTokens.fieldCidrs')}</Text>
                        <TextArea
                            rows={2}
                            style={{ marginTop: 4 }}
                            value={draft.allowed_cidrs_text}
                            placeholder="10.0.0.0/8, 192.168.1.0/24"
                            onChange={v => setDraft(prev => ({ ...prev, allowed_cidrs_text: v }))}
                        />
                    </label>
                    <Space wrap spacing={16}>
                        <label>
                            <Text strong style={{ display: 'block', marginBottom: 4 }}>{t('mcpTokens.fieldMaxTasks')}</Text>
                            <InputNumber
                                min={0}
                                max={100000}
                                value={draft.max_tasks}
                                onChange={v => setDraft(prev => ({ ...prev, max_tasks: Number(v) || 0 }))}
                            />
                        </label>
                        <label>
                            <Text strong style={{ display: 'block', marginBottom: 4 }}>{t('mcpTokens.fieldExpiresDays')}</Text>
                            <InputNumber
                                min={0}
                                max={3650}
                                value={draft.expires_in_days}
                                onChange={v => setDraft(prev => ({ ...prev, expires_in_days: Number(v) || 0 }))}
                            />
                        </label>
                    </Space>
                </div>
            </Modal>
        </SectionCard>
    );
}
