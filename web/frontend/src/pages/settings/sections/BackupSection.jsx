import { useState } from 'react';
import { Banner, Button, Space, Typography } from '@douyinfe/semi-ui';
import { api, downloadFile } from '../../../lib/http';
import { useAuth } from '../../../lib/auth';
import { useT } from '../../../lib/i18n';
import { ErrorBanner, SectionCard } from '../../../components/ui';

export default function BackupSection() {
    const t = useT();
    const { hasPermission } = useAuth();
    const canWrite = hasPermission('config:write');
    const [busy, setBusy] = useState(''), [error, setError] = useState(null), [result, setResult] = useState(null), [file, setFile] = useState(null);
    const run = async action => {
        setError(null);
        setBusy(action);
        try {
            if (action === 'export') {
                await downloadFile('/config/backup/export', { method: 'POST', body: {} });
            } else {
                const data = new FormData();
                data.append('file', file);
                setResult(await api.post('/config/backup/inspect', data, { timeout: 300000 }));
            }
        } catch (e) { setError(e); } finally { setBusy(''); }
    };
    return (
        <SectionCard
            title={t('backup.title', null, '备份与迁移')}
            description={t('backup.desc', null, '备份数据库、Pi 会话、配置、密钥材料、项目工作区、知识库、角色与技能。SQLite 使用一致性快照。')}
        >
            <Banner
                type="warning"
                closeIcon={null}
                description={t('backup.warning', null, '备份含敏感业务数据及密钥材料，请妥善保管。导出前暂停全部任务并关闭定时执行；恢复需要先停止服务，当前页面只验证备份，不覆盖运行中的数据。')}
            />
            <Space style={{ marginTop: 20 }}>
                <Button theme="solid" disabled={!canWrite || !!busy} loading={busy === 'export'} onClick={() => run('export')}>
                    {t('backup.exportBtn', null, '下载实例备份')}
                </Button>
            </Space>
            <Typography.Title heading={5} style={{ marginTop: 24 }}>{t('backup.inspectHeading', null, '验证待恢复备份')}</Typography.Title>
            <input
                aria-label={t('backup.chooseFile', null, '选择备份文件')}
                type="file"
                accept=".gz,.tgz"
                disabled={!canWrite || !!busy}
                onChange={e => { setFile(e.target.files?.[0]); setResult(null); }}
            />
            <Button style={{ marginTop: 12 }} disabled={!file || !canWrite || !!busy} loading={busy === 'inspect'} onClick={() => run('inspect')}>
                {t('backup.inspectBtn', null, '上传并校验备份')}
            </Button>
            <ErrorBanner error={error} />
            {result && (
                <div style={{ marginTop: 16 }}>
                    <Typography.Text strong>
                        {t('backup.inspectPassed', { count: result.manifest?.entries?.length || 0 }, `校验通过：${result.manifest?.entries?.length || 0} 个文件`)}
                    </Typography.Text>
                    <Typography.Paragraph>{result.instructions}</Typography.Paragraph>
                    {result.manifest?.external_secret_key && (
                        <Banner type="warning" closeIcon={null} description={t('backup.externalKeyWarning', null, '此备份使用外部 CSAI_SECRET_KEY，恢复时需要提供原密钥。')} />
                    )}
                </div>
            )}
        </SectionCard>
    );
}
