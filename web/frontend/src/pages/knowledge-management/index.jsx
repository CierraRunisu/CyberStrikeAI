import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Banner, Button, Form, Input, Select, Skeleton, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { IconDelete, IconEdit, IconPlus, IconRefresh, IconSearch, IconSetting } from '@douyinfe/semi-icons';
import { api } from '../../lib/http';
import { useAuth } from '../../lib/auth';
import { useT } from '../../lib/i18n';
import { useDebounced, useResource } from '../../components/hooks';
import { DataTable, ErrorBanner, KeyValueList, MarkdownView, PageHeader, SectionCard, StatGrid, confirmAction, toastError, toastSuccess, Drawer } from '../../components/ui';
import { formatDateTime, formatNumber } from '../../lib/format';

const { Text } = Typography;

function normalizeKnowledgeList(payload) {
    if (Array.isArray(payload?.items)) {
        return {
            items: payload.items,
            total: Number(payload.total ?? payload.items.length) || 0
        };
    }
    if (Array.isArray(payload?.categories)) {
        const items = payload.categories.flatMap(entry => (Array.isArray(entry?.items) ? entry.items : []));
        const total = payload.categories.reduce(
            (sum, entry) => sum + (Number(entry?.itemCount ?? entry?.items?.length) || 0),
            0
        );
        return { items, total };
    }
    return { items: [], total: 0 };
}

export default function KnowledgeManagementPage() {
    const t = useT();
    const navigate = useNavigate();
    const { hasPermission } = useAuth();
    const canWrite = hasPermission('knowledge:write');
    const canReadConfig = hasPermission('config:read');
    const [category, setCategory] = useState('');
    const [keyword, setKeyword] = useState('');
    const debouncedKeyword = useDebounced(keyword, 300);
    const [page, setPage] = useState(1);
    const [pageSize, setPageSize] = useState(20);
    const [editor, setEditor] = useState(null);
    const [detail, setDetail] = useState(null);
    const [saving, setSaving] = useState(false);
    const [searchOpen, setSearchOpen] = useState(false);
    const [searchResult, setSearchResult] = useState(null);
    const detailRequestSeq = useRef(0);
    const editorRequestSeq = useRef(0);

    const list = useResource(
        () => api.get('/knowledge/items', {
            category: category || undefined,
            search: debouncedKeyword || undefined,
            limit: pageSize,
            offset: (page - 1) * pageSize,
            categoryPage: 'false'
        }),
        [category, debouncedKeyword, page, pageSize]
    );
    const stats = useResource(() => api.get('/knowledge/stats'), []);
    const categories = useResource(() => api.get('/knowledge/categories'), []);
    const indexStatus = useResource(() => api.get('/knowledge/index-status'), []);

    const { items, total } = useMemo(() => normalizeKnowledgeList(list.data), [list.data]);
    const knowledgeDisabled = list.data?.enabled === false || indexStatus.data?.enabled === false;
    const categoryOptions = useMemo(
        () => (Array.isArray(categories.data?.categories) ? categories.data.categories : [])
            .map(item => (typeof item === 'string' ? { value: item, label: item } : { value: item.name || item.category, label: item.name || item.category })),
        [categories.data]
    );

    useEffect(() => {
        if (!list.loading && items.length === 0 && total > 0 && page > 1) {
            const maxPage = Math.max(1, Math.ceil(total / pageSize));
            if (page > maxPage) setPage(maxPage);
        }
    }, [items.length, list.loading, page, pageSize, total]);

    const refreshAll = useCallback(() => {
        list.reload();
        stats.reload();
        indexStatus.reload();
    }, [list, stats, indexStatus]);

    const openDetail = useCallback(async record => {
        if (!record) return;
        const seq = ++detailRequestSeq.current;
        if (typeof record.content === 'string' && record.content.length > 0) {
            setDetail({ item: record, loading: false, error: null });
            return;
        }
        setDetail({ item: record, loading: Boolean(record.id), error: null });
        if (!record.id) return;
        try {
            const full = await api.get(`/knowledge/items/${encodeURIComponent(record.id)}`);
            if (seq !== detailRequestSeq.current) return;
            setDetail({ item: { ...record, ...full }, loading: false, error: null });
        } catch (error) {
            if (seq !== detailRequestSeq.current) return;
            setDetail({ item: record, loading: false, error });
        }
    }, []);

    const closeDetail = useCallback(() => {
        detailRequestSeq.current += 1;
        setDetail(null);
    }, []);

    const openEditor = useCallback(async record => {
        const seq = ++editorRequestSeq.current;
        if (!record) {
            setEditor({ item: null, loading: false, error: null, form: null });
            return;
        }
        if (typeof record.content === 'string' && record.content.length > 0) {
            setEditor({ item: record, loading: false, error: null, form: null });
            return;
        }
        setEditor({ item: record, loading: Boolean(record.id), error: null, form: null });
        if (!record.id) return;
        try {
            const full = await api.get(`/knowledge/items/${encodeURIComponent(record.id)}`);
            if (seq !== editorRequestSeq.current) return;
            setEditor(current => (current ? { ...current, item: { ...record, ...full }, loading: false, error: null } : null));
        } catch (error) {
            if (seq !== editorRequestSeq.current) return;
            setEditor(current => (current ? { ...current, loading: false, error } : null));
        }
    }, []);

    const closeEditor = useCallback(() => {
        editorRequestSeq.current += 1;
        setEditor(null);
    }, []);

    const save = async () => {
        if (!editor?.form || editor.loading || editor.error) return;
        const values = await editor.form.validate();
        setSaving(true);
        try {
            const payload = { category: values.category.trim(), title: values.title.trim(), content: values.content };
            if (editor.item?.id) await api.put(`/knowledge/items/${encodeURIComponent(editor.item.id)}`, payload);
            else await api.post('/knowledge/items', payload);
            toastSuccess(editor.item?.id ? t('knowledge.library.updated') : t('knowledge.library.created'));
            closeEditor();
            categories.reload();
            refreshAll();
        } catch (error) {
            toastError(error, t('common.saveFailed'));
        } finally {
            setSaving(false);
        }
    };

    const remove = item => confirmAction({
        title: t('knowledge.library.confirmDelete', { title: item.title }),
        content: t('knowledge.library.irreversible'),
        onOk: async () => {
            await api.del(`/knowledge/items/${encodeURIComponent(item.id)}`);
            toastSuccess(t('common.deleted'));
            categories.reload();
            refreshAll();
        }
    });

    const [scanning, setScanning] = useState(false);
    const scanDirectory = async () => {
        setScanning(true);
        try {
            const result = await api.post('/knowledge/scan');
            if (result?.error) throw new Error(result.error);
            toastSuccess(result?.message || t('knowledge.library.scanDone'));
            categories.reload();
            refreshAll();
        } catch (error) {
            toastError(error, t('knowledge.library.scanError'));
        } finally {
            setScanning(false);
        }
    };

    const [indexing, setIndexing] = useState(false);
    const buildIndex = async full => {
        setIndexing(true);
        try {
            const result = await api.post('/knowledge/index', undefined, { query: { mode: full ? 'full' : 'missing' } });
            if (result?.error) throw new Error(result.error);
            toastSuccess(t('knowledge.library.submitted'));
            indexStatus.reload();
        } catch (error) {
            toastError(error, t('knowledge.library.indexError'));
        } finally {
            setIndexing(false);
        }
    };

    const runSearch = async query => {
        try {
            setSearchResult(await api.post('/knowledge/search', { query, topK: 5 }));
        } catch (error) {
            toastError(error, t('knowledge.library.searchError'));
        }
    };

    const totalEntries = Number(stats.data?.total_items ?? indexStatus.data?.total_items ?? 0);
    const indexedEntries = Number(indexStatus.data?.indexed_items ?? indexStatus.data?.total_indexed ?? 0);
    const pendingEntries = Number(indexStatus.data?.pending_items ?? Math.max(0, totalEntries - indexedEntries));

    const columns = [
        { title: t('common.title'), dataIndex: 'title', render: (value, record) => <Text strong>{value || record.filePath}</Text> },
        { title: t('common.category'), dataIndex: 'category', width: 160, render: value => (value ? <Tag size="small">{value}</Tag> : '—') },
        { title: t('common.updatedAt'), dataIndex: 'updatedAt', width: 180, render: value => formatDateTime(value) },
        {
            title: t('common.actions'), width: 150, render: (_, record) => (
                <Space>
                    <Button size="small" theme="borderless" onClick={() => openDetail(record)}>{t('common.view')}</Button>
                    {canWrite && <Button size="small" theme="borderless" icon={<IconEdit />} onClick={() => openEditor(record)} />}
                    {canWrite && <Button size="small" theme="borderless" type="danger" icon={<IconDelete />} onClick={() => remove(record)} />}
                </Space>
            )
        }
    ];

    return (
        <div>
            <PageHeader
                title={t('knowledge.title', null, '知识管理')}
                description={t('knowledge.library.description')}
                extra={(
                    <Space wrap>
                        {canReadConfig && (
                            <Button icon={<IconSetting />} onClick={() => navigate('/settings?section=knowledge')}>
                                {t('settings.knowledge.title')}
                            </Button>
                        )}
                        <Button icon={<IconRefresh />} onClick={canWrite && !knowledgeDisabled ? scanDirectory : refreshAll} loading={scanning}>{t('common.refresh')}</Button>
                        {canWrite && <Button disabled={knowledgeDisabled || indexing || scanning} onClick={() => buildIndex(false)}>{t('knowledge.buildIndex')}</Button>}
                        {canWrite && <Button disabled={knowledgeDisabled || indexing || scanning} onClick={() => buildIndex(true)}>{t('knowledge.rebuildIndexFull')}</Button>}
                        {canWrite && <Button theme="solid" type="primary" icon={<IconPlus />} disabled={knowledgeDisabled} onClick={() => openEditor(null)}>{t('knowledge.library.add')}</Button>}
                    </Space>
                )}
            />
            {knowledgeDisabled && (
                <Banner
                    type="warning"
                    bordered
                    closeIcon={null}
                    style={{ marginBottom: 16 }}
                    description={(
                        <Space wrap>
                            <span>{list.data?.message || indexStatus.data?.message || t('knowledge.library.disabled')}</span>
                            {canReadConfig && (
                                <Button size="small" theme="solid" type="primary" onClick={() => navigate('/settings?section=knowledge')}>
                                    {t('knowledge.library.enable')}
                                </Button>
                            )}
                        </Space>
                    )}
                />
            )}
            <StatGrid
                columns={4}
                metrics={[
                    { id: 'items', label: t('knowledge.library.entries'), value: formatNumber(totalEntries), loading: stats.loading },
                    { id: 'categories', label: t('knowledge.categories'), value: formatNumber(stats.data?.total_categories || 0), loading: stats.loading },
                    { id: 'indexed', label: t('knowledge.library.indexed'), value: formatNumber(indexedEntries), loading: indexStatus.loading },
                    { id: 'pending', label: t('knowledge.library.pending'), value: formatNumber(pendingEntries), loading: indexStatus.loading }
                ]}
            />
            <SectionCard title={t('knowledge.library.entries')}>
                <ErrorBanner error={list.error} onRetry={() => list.reload()} />
                <DataTable
                    columns={columns}
                    dataSource={items}
                    rowKey="id"
                    loading={list.loading}
                    pagination={{
                        currentPage: page,
                        pageSize,
                        total,
                        onPageChange: setPage,
                        onPageSizeChange: size => { setPageSize(size); setPage(1); }
                    }}
                    toolbar={(
                        <Space>
                            <Input prefix={<IconSearch />} value={keyword} onChange={value => { setKeyword(value); setPage(1); }} placeholder={t('knowledge.library.search')} style={{ width: 220 }} />
                            <Select
                                value={category}
                                onChange={value => { setCategory(value || ''); setPage(1); }}
                                placeholder={t('knowledge.library.all')}
                                style={{ width: 180 }}
                                filter
                                showClear
                                optionList={categoryOptions}
                            />
                            <Button onClick={() => setSearchOpen(true)}>{t('knowledge.library.test')}</Button>
                        </Space>
                    )}
                />
            </SectionCard>

            <Drawer
                title={editor?.item ? t('knowledge.library.edit') : t('knowledge.library.create')}
                visible={Boolean(editor)}
                key={editor?.item?.id || 'new'}
                onCancel={closeEditor}
                onOk={save}
                okButtonProps={{ disabled: Boolean(editor?.loading || editor?.error) }}
                confirmLoading={saving}
                width={760}
            >
                {editor?.error && <ErrorBanner error={editor.error} onRetry={() => openEditor(editor.item)} />}
                {editor?.loading ? (
                    <Skeleton loading placeholder={<Skeleton.Paragraph rows={10} />} />
                ) : (
                    <Form
                        key={`${editor?.item?.id || 'new'}:${editor?.loading ? 'loading' : 'ready'}`}
                        getFormApi={form => setEditor(current => (current ? { ...current, form } : current))}
                        initValues={editor?.item ? { category: editor.item.category, title: editor.item.title, content: editor.item.content || '' } : {}}
                    >
                        <Form.Input field="category" label={t('common.category')} rules={[{ required: true, message: t('knowledge.library.requireCategory') }]} placeholder={t('knowledge.library.example')} />
                        <Form.Input field="title" label={t('common.title')} rules={[{ required: true, message: t('knowledge.library.requireTitle') }]} />
                        <Form.TextArea field="content" label={t('knowledge.library.content')} rules={[{ required: true, message: t('knowledge.library.requireContent') }]} autosize={{ minRows: 10, maxRows: 24 }} />
                    </Form>
                )}
            </Drawer>

            <Drawer title={detail?.item?.title || t('knowledge.library.entry')} visible={Boolean(detail)} onCancel={closeDetail} width={640}>
                {detail?.item && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                        <KeyValueList items={[
                            { label: t('common.category'), value: detail.item.category },
                            { label: t('common.filePath'), value: detail.item.filePath },
                            { label: t('common.createdAt'), value: formatDateTime(detail.item.createdAt) },
                            { label: t('common.updatedAt'), value: formatDateTime(detail.item.updatedAt) }
                        ]} />
                        <ErrorBanner error={detail.error} onRetry={() => openDetail(detail.item)} />
                        {detail.loading ? (
                            <Skeleton loading placeholder={<Skeleton.Paragraph rows={8} />} />
                        ) : (
                            <MarkdownView content={detail.item.content || t('knowledge.library.openSource')} />
                        )}
                    </div>
                )}
            </Drawer>

            <Drawer title={t('knowledge.library.dialog')} visible={searchOpen} onCancel={() => { setSearchOpen(false); setSearchResult(null); }} footer={null} width={720}>
                <Form onSubmit={({ query }) => runSearch(query)}>
                    <Form.Input field="query" label={t('retrievalLogs.query')} rules={[{ required: true, message: t('knowledge.library.enterQuery') }]} />
                    <Button htmlType="submit" theme="solid" type="primary">{t('knowledge.library.searchButton')}</Button>
                </Form>
                {searchResult && (
                    <div style={{ marginTop: 16, display: 'flex', flexDirection: 'column', gap: 8 }}>
                        {(searchResult.results || []).map((hit, index) => (
                            <div key={hit.id || index} style={{ border: '1px solid var(--semi-color-border)', borderRadius: 8, padding: 12 }}>
                                <Space>
                                    <Tag color="blue">#{index + 1}</Tag>
                                    <Text strong>{hit.item?.title || hit.title || hit.id}</Text>
                                    {hit.score !== undefined && <Text type="tertiary">{t('knowledge.library.similarity')} {Number(hit.score).toFixed(3)}</Text>}
                                </Space>
                                <div style={{ marginTop: 8 }}>
                                    <MarkdownView content={String(hit.content || hit.item?.content || '').slice(0, 600)} />
                                </div>
                            </div>
                        ))}
                        {(searchResult.results || []).length === 0 && <Text type="tertiary">{t('knowledge.library.noResults')}</Text>}
                    </div>
                )}
            </Drawer>
        </div>
    );
}
