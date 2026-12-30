import { useEffect, useMemo, useState } from 'react';
import { Button, Modal, Select, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { IconDownload, IconFile, IconFolder, IconRefresh } from '@douyinfe/semi-icons';
import { api, downloadFile } from '../../lib/http';
import { formatDateTime } from '../../lib/format';
import { useT } from '../../lib/i18n';
import { useResource } from '../../components/hooks';
import { DataTable, ErrorBanner, SectionCard, toastError } from '../../components/ui';

const { Text } = Typography;

function formatBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

export default function WorkspaceFilesTab({ id, reloadToken }) {
    const t = useT();
    const [scope, setScope] = useState('');
    const [dirPath, setDirPath] = useState('');
    const [preview, setPreview] = useState(null);
    const [previewLoading, setPreviewLoading] = useState(false);
    const [exporting, setExporting] = useState(false);

    const resource = useResource(
        () => api.get(`/deep-assessments/${encodeURIComponent(id)}/files`, {
            ...(scope ? { scope } : {}),
            ...(dirPath ? { path: dirPath } : {})
        }),
        [id, scope, dirPath, reloadToken]
    );

    const scopes = Array.isArray(resource.data?.scopes) ? resource.data.scopes : [];
    const entries = Array.isArray(resource.data?.entries) ? resource.data.entries : [];
    const activeScope = resource.data?.scope || scope || '';

    useEffect(() => {
        if (!scope && resource.data?.scope) {
            setScope(resource.data.scope);
        }
    }, [resource.data?.scope, scope]);

    const scopeOptions = useMemo(
        () => scopes.map(item => ({
            value: item.id,
            label: `${item.label || item.id}${item.exists ? '' : ` (${t('deepAssessments.filesTab.emptyDir')})`}`
        })),
        [scopes, t]
    );

    const breadcrumbs = useMemo(() => {
        if (!dirPath) return [];
        const parts = dirPath.split('/').filter(Boolean);
        return parts.map((part, idx) => ({
            name: part,
            path: parts.slice(0, idx + 1).join('/')
        }));
    }, [dirPath]);

    const openPreview = async record => {
        if (record.is_dir) {
            setDirPath(record.path);
            return;
        }
        setPreviewLoading(true);
        try {
            const data = await api.get(`/deep-assessments/${encodeURIComponent(id)}/files`, {
                scope: activeScope,
                path: record.path,
                preview: 1
            });
            setPreview(data);
        } catch (err) {
            toastError(err, t('deepAssessments.filesTab.previewFailed'));
        } finally {
            setPreviewLoading(false);
        }
    };

    const downloadEntry = async (record, asZip = false) => {
        try {
            await downloadFile(`/deep-assessments/${encodeURIComponent(id)}/files/download`, {
                query: {
                    scope: activeScope,
                    ...(record?.path ? { path: record.path } : {}),
                    ...(asZip || record?.is_dir ? { format: 'zip' } : {})
                }
            });
        } catch (err) {
            toastError(err, t('deepAssessments.filesTab.downloadFailed'));
        }
    };

    const exportEvidenceBundle = async () => {
        setExporting(true);
        try {
            await downloadFile(`/deep-assessments/${encodeURIComponent(id)}/evidence-zip`);
        } catch (err) {
            toastError(err, t('deepAssessments.filesTab.downloadFailed'));
        } finally {
            setExporting(false);
        }
    };

    const columns = [
        {
            title: t('deepAssessments.filesTab.colName'),
            dataIndex: 'name',
            render: (value, record) => (
                <Space spacing={6}>
                    {record.is_dir ? <IconFolder /> : <IconFile />}
                    <Button
                        theme="borderless"
                        size="small"
                        onClick={() => openPreview(record)}
                    >
                        {value}
                    </Button>
                    {record.is_dir && <Tag size="small" color="cyan">{t('deepAssessments.filesTab.dirTag')}</Tag>}
                </Space>
            )
        },
        {
            title: t('deepAssessments.filesTab.colSize'),
            dataIndex: 'size',
            width: 120,
            render: (value, record) => (record.is_dir ? '—' : formatBytes(value))
        },
        {
            title: t('deepAssessments.filesTab.colModified'),
            dataIndex: 'mod_time',
            width: 190,
            render: value => (value ? formatDateTime(value) : '—')
        },
        {
            title: t('deepAssessments.filesTab.colActions'),
            key: 'actions',
            width: 200,
            render: (_, record) => (
                <Space>
                    {!record.is_dir && (
                        <Button size="small" loading={previewLoading} onClick={() => openPreview(record)}>
                            {t('deepAssessments.filesTab.previewBtn')}
                        </Button>
                    )}
                    <Button
                        size="small"
                        icon={<IconDownload />}
                        onClick={() => downloadEntry(record, record.is_dir)}
                    >
                        {record.is_dir
                            ? t('deepAssessments.filesTab.downloadZipBtn')
                            : t('deepAssessments.filesTab.downloadBtn')}
                    </Button>
                </Space>
            )
        }
    ];

    return (
        <div className="assessment-tab">
            <SectionCard
                title={t('deepAssessments.filesTab.title')}
                description={t('deepAssessments.filesTab.description')}
                extra={(
                    <Space wrap>
                        {activeScope && (
                            <Button
                                size="small"
                                icon={<IconDownload />}
                                onClick={() => downloadEntry({ path: dirPath, is_dir: true }, true)}
                            >
                                {t('deepAssessments.filesTab.downloadScopeZip')}
                            </Button>
                        )}
                        <Button
                            size="small"
                            theme="solid"
                            type="primary"
                            icon={<IconDownload />}
                            loading={exporting}
                            onClick={exportEvidenceBundle}
                        >
                            {t('deepAssessments.filesTab.exportEvidenceZip')}
                        </Button>
                        <Button
                            size="small"
                            icon={<IconRefresh />}
                            loading={resource.loading}
                            onClick={() => resource.reload()}
                        >
                            {t('deepAssessments.refresh')}
                        </Button>
                    </Space>
                )}
            >
                <div className="assessment-toolbar" style={{ flexWrap: 'wrap', gap: 12 }}>
                    <Select
                        value={activeScope}
                        optionList={scopeOptions}
                        onChange={val => {
                            setScope(val || '');
                            setDirPath('');
                        }}
                        placeholder={t('deepAssessments.filesTab.selectScope')}
                        style={{ minWidth: 260 }}
                    />
                    <Space spacing={4} wrap>
                        <Button
                            size="small"
                            theme={dirPath ? 'borderless' : 'light'}
                            onClick={() => setDirPath('')}
                        >
                            /
                        </Button>
                        {breadcrumbs.map(crumb => (
                            <Space key={crumb.path} spacing={4}>
                                <Text type="tertiary">/</Text>
                                <Button
                                    size="small"
                                    theme="borderless"
                                    onClick={() => setDirPath(crumb.path)}
                                >
                                    {crumb.name}
                                </Button>
                            </Space>
                        ))}
                    </Space>
                </div>

                <ErrorBanner error={resource.error} onRetry={() => resource.reload()} />

                <DataTable
                    columns={columns}
                    dataSource={entries}
                    rowKey="path"
                    loading={resource.loading}
                    pagination={false}
                    emptyText={t('deepAssessments.filesTab.emptyFiles')}
                />
            </SectionCard>

            <Modal
                visible={Boolean(preview)}
                title={preview?.name || t('deepAssessments.filesTab.previewBtn')}
                width="min(860px, 95vw)"
                onCancel={() => setPreview(null)}
                footer={(
                    <Space>
                        {preview?.path && (
                            <Button
                                icon={<IconDownload />}
                                onClick={() => downloadEntry({ path: preview.path, is_dir: false })}
                            >
                                {t('deepAssessments.filesTab.downloadBtn')}
                            </Button>
                        )}
                        <Button theme="solid" onClick={() => setPreview(null)}>
                            {t('deepAssessments.close')}
                        </Button>
                    </Space>
                )}
            >
                {preview && (
                    <div>
                        <Text type="tertiary" size="small">
                            {preview.mime_type} · {formatBytes(preview.size)}
                            {preview.truncated ? ` · ${t('deepAssessments.filesTab.truncatedHint')}` : ''}
                        </Text>
                        {preview.is_image && preview.image_base64 ? (
                            <div style={{ marginTop: 12, textAlign: 'center' }}>
                                <img
                                    src={`data:${preview.mime_type || 'image/png'};base64,${preview.image_base64}`}
                                    alt={preview.name}
                                    style={{ maxWidth: '100%', maxHeight: '65vh', borderRadius: 6 }}
                                />
                            </div>
                        ) : preview.is_binary ? (
                            <div style={{ marginTop: 16 }}>
                                <Text type="secondary">{t('deepAssessments.filesTab.binaryNoPreview')}</Text>
                            </div>
                        ) : (
                            <pre
                                style={{
                                    marginTop: 12,
                                    maxHeight: '62vh',
                                    overflow: 'auto',
                                    padding: 12,
                                    borderRadius: 6,
                                    background: 'var(--semi-color-fill-0)',
                                    whiteSpace: 'pre-wrap',
                                    overflowWrap: 'anywhere'
                                }}
                            >
                                {preview.content || ''}
                            </pre>
                        )}
                    </div>
                )}
            </Modal>
        </div>
    );
}
