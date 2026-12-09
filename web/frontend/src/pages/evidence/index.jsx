import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Banner, Button, Input, InputNumber, Select, SideSheet, Space, Switch, Table, Tabs, Tag, TextArea, Typography } from '@douyinfe/semi-ui';
import './page.css';
import { api, downloadFile } from '../../lib/http';
import { useAuth } from '../../lib/auth';
import { useT } from '../../lib/i18n';
import { useResource } from '../../components/hooks';
import { ErrorBanner, PageHeader, SectionCard, toastSuccess } from '../../components/ui';

const ROLE_COLORS = { baseline: 'grey', proof: 'red', verification: 'green', supporting: 'blue' };

export function EvidencePanel({ vulnerabilityId = '', conversationId = '', assessmentId = '', executionId = '' }) {
    const t = useT();
    const { hasPermission } = useAuth();
    const [kind, setKind] = useState('http');
    const [offset, setOffset] = useState(0);
    const [selected, setSelected] = useState(null);
    const [error, setError] = useState(null);
    const [busy, setBusy] = useState(false);
    const [role, setRole] = useState('supporting');
    const [note, setNote] = useState('');
    const [vuln, setVuln] = useState(vulnerabilityId);
    const [draft, setDraft] = useState(null);
    const [projects, setProjects] = useState([]);
    const [vulnOptions, setVulnOptions] = useState([]);

    useEffect(() => { setVuln(vulnerabilityId); }, [vulnerabilityId]);
    useEffect(() => { setOffset(0); }, [conversationId, vulnerabilityId, assessmentId, executionId]);

    useEffect(() => {
        if (!draft || draft.replay_of || !hasPermission('project:read')) return;
        let active = true;
        api.get('/projects', { limit: 100 })
            .then(data => { if (active) setProjects(Array.isArray(data) ? data : (data.projects || data.items || [])); })
            .catch(() => {});
        return () => { active = false; };
    }, [!!draft, draft?.replay_of, hasPermission]);

    useEffect(() => {
        if (!selected || selected.record?.kind !== 'http' || !hasPermission('vulnerability:read')) return;
        let active = true;
        const query = { limit: 100 };
        if (selected.record.project_id) query.project_id = selected.record.project_id;
        else if (selected.record.conversation_id) query.conversation_id = selected.record.conversation_id;
        api.get('/vulnerabilities', query)
            .then(data => {
                if (!active) return;
                const list = Array.isArray(data) ? data : (data?.vulnerabilities || data?.items || []);
                setVulnOptions(list.filter(item => item?.id && !item.archived).map(item => ({
                    value: item.id,
                    label: `${item.title || item.id} (${item.id.slice(0, 8)})`
                })));
            })
            .catch(() => {});
        return () => { active = false; };
    }, [selected?.record?.id, hasPermission]);

    const resource = useResource(
        () => api.get('/evidence', {
            kind,
            conversation_id: conversationId,
            vulnerability_id: vulnerabilityId,
            assessment_id: assessmentId,
            execution_id: executionId,
            offset,
            limit: 30
        }),
        [kind, conversationId, vulnerabilityId, assessmentId, executionId, offset]
    );

    const roleLabel = value => ({
        baseline: t('evidence.roleBaseline', null, '基线'),
        proof: t('evidence.roleProof', null, '证明'),
        verification: t('evidence.roleVerification', null, '复测'),
        supporting: t('evidence.roleSupporting', null, '辅助')
    }[value] || value);

    const open = async id => {
        setError(null);
        try {
            const detail = await api.get(`/evidence/${id}`);
            setSelected(detail);
            if (!vulnerabilityId) setVuln('');
            setRole(detail?.record?.source === 'web_fetch' ? 'supporting' : 'proof');
            setNote('');
        } catch (e) {
            setError(e);
        }
    };

    const startReplay = () => {
        const r = selected.record;
        const headers = Object.fromEntries(
            Object.entries(r.payload?.request_headers || {})
                .filter(([, v]) => !v.join('').includes('[REDACTED]'))
                .map(([k, v]) => [k, v.join(', ')])
        );
        setDraft({
            url: r.url,
            method: r.method,
            headers: JSON.stringify(headers, null, 2),
            body: selected.request_text || '',
            timeout_seconds: 30,
            insecure: false,
            conversation_id: r.conversation_id,
            project_id: r.project_id,
            replay_of: r.id
        });
        setSelected(null);
    };

    const send = async () => {
        setBusy(true);
        setError(null);
        try {
            const raw = JSON.parse(draft.headers || '{}');
            const headers = {};
            for (const [key, value] of Object.entries(raw)) {
                headers[key] = Array.isArray(value) ? value : [String(value)];
            }
            const payload = {
                url: draft.url,
                method: draft.method,
                headers,
                body: draft.body || '',
                ...(draft.timeout_seconds ? { timeout_seconds: Number(draft.timeout_seconds) } : {}),
                ...(draft.insecure ? { insecure: true } : {}),
                ...(draft.conversation_id ? { conversation_id: draft.conversation_id } : {}),
                ...(draft.project_id ? { project_id: draft.project_id } : {}),
                ...(draft.replay_of ? { replay_of: draft.replay_of } : {})
            };
            const response = await api.post('/evidence/request', payload);
            toastSuccess(`HTTP ${response.status} · ${response.duration_ms} ms`);
            setDraft(null);
            await resource.reload();
            if (response.evidence_id) await open(response.evidence_id);
        } catch (e) {
            setError(e);
        } finally {
            setBusy(false);
        }
    };

    const columns = [
        { title: t('evidence.colSource', null, '来源'), dataIndex: 'source', width: 150 },
        {
            title: t('evidence.colTarget', null, '目标'),
            dataIndex: 'url',
            render: (v, r) => (
                <Space wrap spacing={6}>
                    <Button theme="borderless" onClick={() => open(r.id)} style={{ maxWidth: '100%', whiteSpace: 'normal', overflowWrap: 'anywhere' }}>
                        {r.method} {v}
                    </Button>
                    {Array.isArray(r.bindings) && r.bindings.map(b => (
                        <Tag key={b.role} size="small" color={ROLE_COLORS[b.role] || 'blue'} title={b.note || undefined}>
                            {roleLabel(b.role)}
                        </Tag>
                    ))}
                </Space>
            )
        },
        { title: t('evidence.colStatus', null, '状态'), dataIndex: 'status', width: 80 },
        { title: t('evidence.colDuration', null, '耗时 ms'), dataIndex: 'duration_ms', width: 100 },
        { title: t('evidence.colTime', null, '时间'), dataIndex: 'created_at', width: 180, render: v => new Date(v).toLocaleString() }
    ];

    const roleOptions = [
        { value: 'baseline', label: roleLabel('baseline'), disabled: selected?.record?.source === 'web_fetch' },
        { value: 'proof', label: roleLabel('proof'), disabled: selected?.record?.source === 'web_fetch' },
        { value: 'verification', label: roleLabel('verification'), disabled: selected?.record?.source === 'web_fetch' },
        { value: 'supporting', label: roleLabel('supporting') }
    ];

    return <>
        <Space wrap style={{ marginBottom: 16 }}>
            {!vulnerabilityId && (
                <Select
                    aria-label={t('evidence.kindLabel', null, '记录类型')}
                    value={kind}
                    onChange={v => { setKind(v); setOffset(0); }}
                    optionList={[
                        { value: 'http', label: t('evidence.kindHttp', null, 'HTTP 证据') },
                        { value: 'llm', label: t('evidence.kindLlm', null, '模型诊断') }
                    ]}
                />
            )}
            <Button onClick={() => resource.reload()}>{t('common.refresh', null, '刷新')}</Button>
            {hasPermission('agent:execute') && (
                <Button onClick={() => setDraft({ url: '', method: 'GET', headers: '{}', body: '', timeout_seconds: 30, insecure: false, conversation_id: conversationId })}>
                    {t('evidence.newRequest', null, '新建 HTTP 请求')}
                </Button>
            )}
        </Space>
        <ErrorBanner error={error || resource.error} />
        <Table size="small" scroll={{ x: 820 }} loading={resource.loading} pagination={false} dataSource={resource.data?.items || []} rowKey="id" columns={columns} />
        <Space style={{ marginTop: 12 }}>
            <Button disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 30))}>{t('common.previousPage', null, '上一页')}</Button>
            <Button disabled={!resource.data?.has_more} onClick={() => setOffset(resource.data.next_offset)}>{t('common.nextPage', null, '下一页')}</Button>
        </Space>

        <SideSheet visible={!!selected} title={t('evidence.detailTitle', null, '记录详情')} width="min(850px, 100vw)" onCancel={() => setSelected(null)}>
            {selected && <>
                <Typography.Paragraph style={{ overflowWrap: 'anywhere' }}>
                    {selected.record.id} · {selected.record.source}<br />
                    {selected.record.url}<br />
                    SHA-256：{selected.record.sha256}
                </Typography.Paragraph>
                {selected.record.truncated && (
                    <Banner type="warning" closeIcon={null} description={t('evidence.truncatedHint', null, '正文达到保存上限；此记录包含截断标记，不能当作完整数据包。')} />
                )}
                {selected.record.source === 'pi_native_provider' && (
                    <Banner type="info" closeIcon={null} description={t('evidence.piNativeHint', null, '使用 Pi 原生回调：请求 payload、响应状态、provider 流事件及最终会话结果。事件不是逐字节 SSE。')} />
                )}
                <Space wrap>
                    <Button onClick={() => downloadFile(`/evidence/${selected.record.id}/export`)}>{t('evidence.exportRedacted', null, '导出脱敏记录')}</Button>
                    {selected.record.kind === 'http' && hasPermission('agent:execute') && (
                        <Button onClick={startReplay}>{t('evidence.editAndReplay', null, '编辑并重发')}</Button>
                    )}
                </Space>
                <Tabs>
                    <Tabs.TabPane itemKey="request" tab={t('evidence.tabRequest', null, '请求')}>
                        <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
                            {JSON.stringify(selected.record.payload?.request_headers, null, 2)}{'\n\n'}{selected.request_text}
                        </pre>
                    </Tabs.TabPane>
                    <Tabs.TabPane itemKey="response" tab={t('evidence.tabResponse', null, '响应')}>
                        <pre style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>
                            {JSON.stringify(selected.record.payload?.response_headers, null, 2)}{'\n\n'}{selected.response_text}
                        </pre>
                    </Tabs.TabPane>
                </Tabs>
                {selected.record.kind === 'http' && hasPermission('vulnerability:write') && (
                    <SectionCard title={t('evidence.bindTitle', null, '关联漏洞证据')}>
                        <div className="evidence-form">
                            <label>
                                {t('evidence.vulnLabel', null, '目标漏洞')}
                                {vulnOptions.length > 0 ? (
                                    <Select
                                        filter
                                        allowCreate
                                        showClear
                                        placeholder={t('evidence.vulnSelectPlaceholder', null, '选择同项目/同对话漏洞，或直接输入漏洞 ID')}
                                        value={vuln || undefined}
                                        onChange={v => setVuln(v || '')}
                                        optionList={vulnOptions}
                                    />
                                ) : (
                                    <Input value={vuln} onChange={setVuln} placeholder={t('evidence.vulnInputPlaceholder', null, '输入漏洞 ID')} />
                                )}
                            </label>
                            <label>
                                {t('evidence.roleLabel', null, '证据用途')}
                                <Select aria-label={t('evidence.roleLabel', null, '证据用途')} value={role} onChange={setRole} optionList={roleOptions} />
                            </label>
                            <label>
                                {t('evidence.noteLabel', null, '备注（可选）')}
                                <Input value={note} onChange={setNote} placeholder={t('evidence.notePlaceholder', null, '例如：登录越权复现响应包 / 修复后复测验证')} />
                            </label>
                            <Button
                                theme="solid"
                                disabled={!vuln}
                                onClick={async () => {
                                    try {
                                        await api.post(`/evidence/${selected.record.id}/bind`, { vulnerability_id: vuln, role, note });
                                        toastSuccess(t('evidence.bindSuccess', null, '证据已关联'));
                                        resource.reload();
                                    } catch (e) {
                                        setError(e);
                                    }
                                }}
                            >
                                {t('evidence.bindAction', null, '关联')}
                            </Button>
                        </div>
                    </SectionCard>
                )}
            </>}
        </SideSheet>

        <SideSheet visible={!!draft} title={t('evidence.repeaterTitle', null, 'HTTP 请求重发器')} width="min(850px, 100vw)" onCancel={() => !busy && setDraft(null)}>
            {draft && <>
                <Banner type="info" closeIcon={null} description={t('evidence.repeaterHint', null, '仅发送一次，不自动跟随重定向，使用当前全局测试代理设置。已脱敏的认证信息需要重新填写；请核对目标及写入类请求的影响。')} />
                <div className="evidence-form">
                    <label>
                        {t('evidence.projectLabel', null, '归属项目')}
                        <Select
                            aria-label={t('evidence.projectLabel', null, '归属项目')}
                            placeholder={t('evidence.noProject', null, '未关联项目')}
                            showClear
                            disabled={!!draft.replay_of || !!draft.conversation_id}
                            value={draft.project_id || undefined}
                            onChange={v => setDraft({ ...draft, project_id: v || '' })}
                            optionList={projects.map(p => ({ value: p.id, label: p.name }))}
                        />
                    </label>
                    <label>
                        {t('evidence.methodLabel', null, '方法')}
                        <Select value={draft.method} onChange={v => setDraft({ ...draft, method: v })} optionList={['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'].map(v => ({ value: v, label: v }))} />
                    </label>
                    <label>
                        URL
                        <Input value={draft.url} onChange={v => setDraft({ ...draft, url: v })} />
                    </label>
                    <Space wrap spacing={16}>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <span>{t('evidence.timeoutLabel', null, '超时（秒）')}</span>
                            <InputNumber min={1} max={120} value={draft.timeout_seconds ?? 30} onChange={v => setDraft({ ...draft, timeout_seconds: Number(v) || 30 })} style={{ width: 110 }} />
                        </label>
                        <Space>
                            <Switch aria-label={t('evidence.insecureLabel', null, '允许自签名证书或旧版 TLS')} checked={!!draft.insecure} onChange={v => setDraft({ ...draft, insecure: v })} />
                            <Typography.Text>{t('evidence.insecureLabel', null, '允许自签名证书或旧版 TLS')}</Typography.Text>
                        </Space>
                    </Space>
                    <label>
                        {t('evidence.headersLabel', null, '请求头 JSON')}
                        <TextArea value={draft.headers} onChange={v => setDraft({ ...draft, headers: v })} rows={5} />
                    </label>
                    <label>
                        {t('evidence.bodyLabel', null, '正文')}
                        <TextArea value={draft.body} onChange={v => setDraft({ ...draft, body: v })} rows={8} />
                    </label>
                    <ErrorBanner error={error} />
                    <Button theme="solid" loading={busy} disabled={!draft.url || busy} onClick={send}>{t('evidence.sendOnce', null, '发送一次')}</Button>
                </div>
            </>}
        </SideSheet>
    </>;
}

export default function EvidencePage() {
    const t = useT();
    const [params] = useSearchParams();
    return <>
        <PageHeader
            title={t('evidence.pageTitle', null, '证据与诊断')}
            description={t('evidence.pageDesc', null, '追溯 HTTP 请求、漏洞证据及模型调用。记录来自统一执行层，按账号权限展示。')}
        />
        <SectionCard>
            <EvidencePanel
                conversationId={params.get('conversation') || ''}
                vulnerabilityId={params.get('vulnerability') || ''}
                assessmentId={params.get('assessment') || ''}
                executionId={params.get('execution') || ''}
            />
        </SectionCard>
    </>;
}
