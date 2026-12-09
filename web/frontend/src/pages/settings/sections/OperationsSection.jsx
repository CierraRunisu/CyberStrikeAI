import { useEffect, useState } from 'react';
import { Banner, Button, Input, Space, Switch, Typography } from '@douyinfe/semi-ui';
import { api } from '../../../lib/http';
import { useAuth } from '../../../lib/auth';
import { useT } from '../../../lib/i18n';
import { useResource } from '../../../components/hooks';
import { ErrorBanner, SectionCard, toastSuccess } from '../../../components/ui';
import { LoadingBlock, PermissionBanner } from './common';

export default function OperationsSection() {
    const t = useT();
    const { hasPermission } = useAuth();
    const canRead = hasPermission('config:read'), canWrite = hasPermission('config:write');
    const resource = useResource(() => api.get('/config/operations'), [], { skip: !canRead });
    const [form, setForm] = useState(null), [busy, setBusy] = useState(false), [error, setError] = useState(null), [status, setStatus] = useState(null);
    useEffect(() => { if (resource.data) setForm(resource.data); }, [resource.data]);
    if (!canRead) return <PermissionBanner permission="config:read" />;
    if (resource.loading) return <LoadingBlock />;
    if (!form) return <ErrorBanner error={resource.error} />;
    const locked = busy || !canWrite;
    const update = (key, value) => setForm(prev => {
        const next = { ...prev, [key]: value };
        // Enabling HTTP request or web_fetch turns on HTTP evidence persistence by default
        // when neither was previously active, avoiding empty evidence_id confusion.
        if ((key === 'http_enabled' || key === 'fetch_enabled') && value && !prev.http_enabled && !prev.fetch_enabled && !prev.record_http) {
            next.record_http = true;
        }
        return next;
    });
    const sandbox = (key, value) => setForm(prev => ({ ...prev, sandbox: { ...prev.sandbox, [key]: value } }));
    const save = async () => {
        setBusy(true); setError(null);
        try {
            const saved = await api.put('/config/operations', form);
            resource.setData(saved);
            toastSuccess(t('operations.saved', null, '全局能力配置已保存'));
        } catch (e) { setError(e); } finally { setBusy(false); }
    };
    const switches = [
        ['fetch_enabled', t('operations.fetchEnabled', null, '启用网页正文读取 web_fetch')],
        ['http_enabled', t('operations.httpEnabled', null, '启用 HTTP 请求与重发工具')],
        ['record_http', t('operations.recordHttp', null, '保存 HTTP 证据')],
        ['record_llm', t('operations.recordLlm', null, '保存模型请求诊断')],
        ['script_review', t('operations.scriptReview', null, '审批时审查脚本快照')],
        ['allow_private_http', t('operations.allowPrivateHttp', null, '允许 HTTP 请求工具访问私网目标')]
    ];
    return <>
        <SectionCard
            title={t('operations.researchTitle', null, '全局研究与证据')}
            description={t('operations.researchDesc', null, '普通对话、Pi 多代理、批量任务和深度测评共用。')}
        >
            {switches.map(([key, label]) => (
                <div key={key} style={{ marginBottom: 16 }}>
                    <Space>
                        <Switch aria-label={label} checked={!!form[key]} disabled={locked} onChange={v => update(key, v)} />
                        <Typography.Text>{label}</Typography.Text>
                    </Space>
                </div>
            ))}
            <Banner
                type="info"
                closeIcon={null}
                description={t('operations.researchBanner', null, '网页读取只访问公开地址。HTTP 请求不会自动重试或跟随重定向；保存 HTTP 证据同时覆盖 http_request、http-framework-test 与网页读取。模型诊断使用 Pi 原生 provider 回调；正文加密保存，模型凭据脱敏。')}
            />
            <div className="settings-vision-grid" style={{ marginTop: 16 }}>
                <label className="settings-field">
                    {t('operations.retentionDays', null, '记录保留天数')}
                    <Input type="number" min={1} max={365} value={String(form.retention_days)} disabled={locked} onChange={v => update('retention_days', Number(v))} />
                </label>
                <label className="settings-field">
                    {t('operations.maxBodyBytes', null, '每份正文最大字节数')}
                    <Input type="number" min={4096} max={2097152} value={String(form.max_body_bytes)} disabled={locked} onChange={v => update('max_body_bytes', Number(v))} />
                </label>
            </div>
            <Typography.Paragraph type="tertiary">
                {t('operations.retentionHint', null, '已绑定漏洞的证据不随记录保留期删除。开启模型诊断会保存会话上下文，仅具备全局配置与监控查看权限的账号可查看。可在对话顶栏、深度测评证据页、漏洞详情抽屉或「MCP → 证据与诊断」中统一查询、导出和重发。')}
            </Typography.Paragraph>
        </SectionCard>
        <SectionCard
            title={t('operations.sandboxTitle', null, '任务容器')}
            description={t('operations.sandboxDesc', null, 'Pi 使用原生工具及 operations 接口；命令在独立非 root Docker 容器内执行，关闭后沿用现有进程治理。')}
        >
            <Space>
                <Switch aria-label={t('operations.sandboxEnabled', null, '启用任务容器')} checked={!!form.sandbox?.enabled} disabled={locked} onChange={v => sandbox('enabled', v)} />
                <Typography.Text>{t('operations.sandboxEnabled', null, '启用任务容器')}</Typography.Text>
            </Space>
            <div className="settings-vision-grid" style={{ marginTop: 16 }}>
                <label className="settings-field settings-field-wide">
                    {t('operations.sandboxImage', null, '工具镜像')}
                    <Input value={form.sandbox?.image || ''} disabled={locked} onChange={v => sandbox('image', v)} />
                </label>
                <label className="settings-field">
                    {t('operations.sandboxNetwork', null, 'Docker 网络')}
                    <Input value={form.sandbox?.network || 'none'} disabled={locked} onChange={v => sandbox('network', v)} />
                </label>
                {[
                    ['memory_mib', t('operations.sandboxMemory', null, '内存上限 MiB')],
                    ['cpus', t('operations.sandboxCpus', null, 'CPU 上限')],
                    ['pids', t('operations.sandboxPids', null, '进程数上限')]
                ].map(([key, label]) => (
                    <label className="settings-field" key={key}>
                        {label}
                        <Input type="number" value={String(form.sandbox?.[key] ?? '')} disabled={locked} onChange={v => sandbox(key, Number(v))} />
                    </label>
                ))}
            </div>
            <Banner
                type="info"
                closeIcon={null}
                description={t('operations.sandboxBanner', null, '默认 none 禁止联网；bridge 使用容器网络，自定义网络需由管理员预先配置。容器不共享宿主文件系统，只挂载本会话工作区（技能目录仅只读加载）。镜像需包含任务所用工具，Docker 不可用时明确失败，不回退到宿主执行。')}
            />
            <Button style={{ marginTop: 12 }} onClick={async () => { setError(null); try { setStatus(await api.get('/config/operations/sandbox')); } catch (e) { setError(e); } }}>
                {t('operations.checkSandbox', null, '检查 Docker 与运行容器')}
            </Button>
            {status && (
                <Typography.Paragraph>
                    {status.available ? t('operations.dockerAvailable', null, 'Docker 可用') : t('operations.dockerUnavailable', null, 'Docker 不可用')}
                    {' · '}
                    {t('operations.managedContainers', { count: status.instances?.length || 0 }, `当前受管容器 ${status.instances?.length || 0} 个`)}
                </Typography.Paragraph>
            )}
        </SectionCard>
        <ErrorBanner error={error} />
        <Button theme="solid" disabled={locked} loading={busy} onClick={save}>{t('operations.save', null, '保存全局能力配置')}</Button>
    </>;
}
