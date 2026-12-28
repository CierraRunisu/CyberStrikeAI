import { useEffect, useState } from 'react';
import { Button, Input, Select, Skeleton, Space, Tag, Typography } from '@douyinfe/semi-ui';
import { IconChevronDown, IconChevronUp, IconFolder, IconPlus, IconRefresh, IconSearch } from '@douyinfe/semi-icons';
import { useDebounced, useResource } from '../../components/hooks';
import { DataTable, Drawer, ErrorBanner, SectionCard, toastSuccess } from '../../components/ui';
import { formatDateTime } from '../../lib/format';
import { api } from '../../lib/http';
import { useT } from '../../lib/i18n';
import { errorProp } from './helpers';

const { Text } = Typography;
const PAGE_SIZE = 10;

function toggle(values, value) {
    return values.includes(value) ? values.filter(entry => entry !== value) : [...values, value];
}

function sameOrder(a, b) {
    return a.length === b.length && a.every((entry, i) => entry === b[i]);
}

function DocumentDrawer({ item, onClose }) {
    const t = useT();
    const source = useResource(() => api.get(`/knowledge/items/${encodeURIComponent(item.id)}`), [item.id]);
    return (
        <Drawer visible title={item.title} onCancel={onClose} width="min(680px, 100vw)">
            <ErrorBanner error={errorProp(source.error)} onRetry={source.reload} />
            {source.loading && <Skeleton loading placeholder={<Skeleton.Paragraph rows={8} />} />}
            {!source.loading && source.data?.enabled === false && <Text type="warning">{t('knowledge.library.disabled')}</Text>}
            {!source.loading && !source.error && source.data && source.data.enabled !== false && (
                <div className="project-detail-stack">
                    <Text type="secondary">{source.data.category} · {formatDateTime(source.data.updatedAt)}</Text>
                    <pre className="project-knowledge-text" dir="auto">{source.data.content || t('common.noData')}</pre>
                </div>
            )}
        </Drawer>
    );
}

function KnowledgePicker({ initialCategory, initial, data, editable, saving, conflict, error, onSave, onClose, onView }) {
    const t = useT();
    const [category, setCategory] = useState(initialCategory);
    const [keyword, setKeyword] = useState('');
    const [page, setPage] = useState(1);
    const [folders, setFolders] = useState(initial.categories);
    const [pinned, setPinned] = useState(initial.pinned_item_ids);
    const query = useDebounced(keyword.trim(), 300);
    const categories = useResource(() => api.get('/knowledge/categories'), [], { skip: !editable });
    const list = useResource(() => api.get('/knowledge/items', {
        category, search: query, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE, categoryPage: 'false'
    }), [category, query, page]);
    const total = list.data?.total ?? 0;
    useEffect(() => {
        if (!list.loading && !list.error) {
            const last = Math.max(1, Math.ceil(total / PAGE_SIZE));
            if (page > last) setPage(last);
        }
    }, [total, list.loading, list.error, page]);

    const linked = folders.includes(category);
    const dirty = !sameOrder(folders, initial.categories) || !sameOrder(pinned, initial.pinned_item_ids);
    const disabled = categories.data?.enabled === false || list.data?.enabled === false;
    const blocked = saving || disabled || conflict;
    const columns = [
        {
            title: t('common.title'), dataIndex: 'title',
            render: (title, item) => (
                <div className="project-knowledge-source">
                    <Text strong>{title}</Text>
                    <Text size="small" type="tertiary">{item.category}</Text>
                </div>
            )
        },
        {
            title: t('common.actions'), dataIndex: 'id',
            render: (id, item) => {
                const selected = pinned.includes(id);
                return (
                    <Space wrap>
                        <Button theme="borderless" size="small" onClick={() => onView(item)}>{t('projects.knowledge.view')}</Button>
                        {editable && (
                            <Button size="small" type={selected ? 'tertiary' : 'primary'}
                                disabled={blocked || (!selected && pinned.length >= data.max_pinned_items)}
                                onClick={() => setPinned(toggle(pinned, id))}>
                                {selected ? t('projects.knowledge.unpin') : t('projects.knowledge.pin')}
                            </Button>
                        )}
                    </Space>
                );
            }
        }
    ];
    return (
        <Drawer visible className="project-knowledge-picker" width="min(720px, 100vw)"
            title={editable ? t('projects.knowledge.choose') : category}
            onCancel={onClose} maskClosable={!dirty}
            onOk={editable ? () => onSave({ ...initial, categories: folders, pinned_item_ids: pinned }) : undefined}
            okText={t('projects.knowledge.save')} okButtonProps={{ disabled: !dirty || blocked }}
            cancelButtonProps={{ disabled: saving }} confirmLoading={saving}>
            <div className="project-detail-stack">
                {error}
                {disabled ? <Text type="warning">{t('knowledge.library.disabled')}</Text> : (
                    <>
                        {editable && (
                            <>
                                <Text type="secondary">{t('projects.knowledge.chooseHint')}</Text>
                                <ErrorBanner error={errorProp(categories.error)} onRetry={categories.reload} />
                                <div className="project-knowledge-controls">
                                    <Select aria-label={t('common.category')} filter showClear loading={categories.loading}
                                        placeholder={t('knowledge.library.all')} value={category || undefined}
                                        onChange={next => { setCategory(next || ''); setPage(1); }}
                                        optionList={(categories.data?.categories || []).map(name => ({ value: name, label: name }))} />
                                    <Button disabled={blocked || !category || (!linked && folders.length >= data.max_categories)}
                                        onClick={() => setFolders(toggle(folders, category))}>
                                        {linked ? t('projects.knowledge.unlink') : t('projects.knowledge.linkCurrent')}
                                    </Button>
                                </div>
                                <Space wrap>
                                    <Text type="tertiary">{t('projects.knowledge.folders')} {folders.length} / {data.max_categories}</Text>
                                    <Text type="tertiary">{t('projects.knowledge.pinned')} {pinned.length} / {data.max_pinned_items}</Text>
                                    {dirty && <Tag color="orange">{t('projects.knowledge.pending')}</Tag>}
                                </Space>
                            </>
                        )}
                        <Input prefix={<IconSearch />} showClear value={keyword} placeholder={t('knowledge.library.search')}
                            onChange={value => { setKeyword(value); setPage(1); }} />
                        <ErrorBanner error={errorProp(list.error)} onRetry={list.reload} />
                        {!list.error && (
                            <DataTable columns={columns} rowKey="id" size="small"
                                dataSource={list.data?.items || []} loading={list.loading || keyword.trim() !== query}
                                pagination={{ currentPage: page, pageSize: PAGE_SIZE, total, onPageChange: setPage, showSizeChanger: false }} />
                        )}
                    </>
                )}
            </div>
        </Drawer>
    );
}

export default function KnowledgePanel({ projectId, canWrite, archived, onRefresh }) {
    const t = useT();
    const path = `/projects/${encodeURIComponent(projectId)}/knowledge`;
    const resource = useResource(() => api.get(path), [path]);
    const [picker, setPicker] = useState(null);
    const [view, setView] = useState(null);
    const [saving, setSaving] = useState(false);
    const [saveError, setSaveError] = useState(null);
    const { data, loading, error } = resource;
    const editable = canWrite && !archived && data?.can_edit !== false;
    const pins = data?.pinned_items || [];
    const folders = data?.categories || [];
    const initial = {
        version: data?.version,
        categories: folders.map(folder => folder.category),
        pinned_item_ids: pins.map(pin => pin.id)
    };
    const conflict = saveError?.status === 409;
    const blocked = saving || loading || conflict;

    function refresh() {
        if (saving) return;
        setSaveError(null);
        setPicker(null);
        resource.reload();
        onRefresh();
    }

    async function save(next) {
        if (blocked || !editable) return;
        setSaveError(null);
        setSaving(true);
        try {
            const updated = await api.put(path, next);
            resource.setData(updated);
            setPicker(null);
            toastSuccess(t('projects.saved'));
        } catch (err) {
            setSaveError(err);
        } finally {
            setSaving(false);
        }
    }

    function move(index, offset) {
        const ids = [...initial.pinned_item_ids];
        const other = index + offset;
        [ids[index], ids[other]] = [ids[other], ids[index]];
        save({ ...initial, pinned_item_ids: ids });
    }

    const saveBanner = <ErrorBanner
        error={conflict ? { message: t('projects.knowledge.conflict') } : errorProp(saveError, t('common.saveFailed'))}
        onRetry={conflict ? refresh : undefined} />;

    return (
        <SectionCard className="project-knowledge" bodyClassName="project-detail-stack"
            title={t('projects.knowledge.title')}
            extra={<Button theme="borderless" icon={<IconRefresh />} aria-label={t('common.refresh')}
                loading={loading} disabled={saving} onClick={refresh} />}>
            <ErrorBanner error={errorProp(error)} onRetry={refresh} />
            {loading && <Skeleton loading placeholder={<Skeleton.Paragraph rows={5} />} />}
            {!error && !loading && data?.enabled === false && <Text type="tertiary">{t('knowledge.library.disabled')}</Text>}
            {!error && !loading && data?.enabled && (
                <>
                    <Text type="secondary">{t('projects.knowledge.shared')}</Text>
                    {!editable && <Text type="tertiary">{archived ? t('projects.knowledge.archived') : t('projects.knowledge.readOnly')}</Text>}
                    {picker === null && saveBanner}
                    <div className="project-knowledge-row">
                        <div className="project-knowledge-source">
                            <Text strong>{t('projects.knowledge.pinned')} · {pins.length}</Text>
                            <Text size="small" type="tertiary">
                                {t('projects.knowledge.budget', { used: data.preview_runes, limit: data.preview_limit })}
                            </Text>
                        </div>
                        {editable && <Button icon={<IconPlus aria-hidden="true" />} disabled={blocked} onClick={() => setPicker('')}>
                            {t('projects.knowledge.addPin')}
                        </Button>}
                    </div>
                    {!pins.length && <Text type="tertiary">{t('projects.knowledge.noPins')}</Text>}
                    {pins.map((item, i) => (
                        <article className="project-knowledge-pin" key={item.id}>
                            <div className="project-knowledge-row">
                                <div className="project-knowledge-source">
                                    <Text strong>{item.title || item.id}</Text>
                                    {item.missing
                                        ? <Text type="warning">{t('projects.knowledge.missing')}</Text>
                                        : <Text type="tertiary" size="small">{item.category} · {formatDateTime(item.updated_at)}</Text>}
                                </div>
                                <Space spacing={4} wrap>
                                    {!item.missing && <Button size="small" theme="borderless" onClick={() => setView(item)}>
                                        {t('projects.knowledge.view')}
                                    </Button>}
                                    {editable && (
                                        <>
                                            <Button size="small" theme="borderless" aria-label={t('projects.knowledge.up')}
                                                icon={<IconChevronUp />} disabled={blocked || i === 0} onClick={() => move(i, -1)} />
                                            <Button size="small" theme="borderless" aria-label={t('projects.knowledge.down')}
                                                icon={<IconChevronDown />} disabled={blocked || i === pins.length - 1} onClick={() => move(i, 1)} />
                                            <Button size="small" theme="borderless" type="tertiary" disabled={blocked}
                                                onClick={() => save({ ...initial, pinned_item_ids: toggle(initial.pinned_item_ids, item.id) })}>
                                                {t('projects.knowledge.unpin')}
                                            </Button>
                                        </>
                                    )}
                                </Space>
                            </div>
                            {item.preview && <pre dir="auto" className="project-knowledge-text">{item.preview}</pre>}
                            {!item.missing && item.total_runes === 0 && <Text type="tertiary">{t('common.noData')}</Text>}
                            {item.truncated && <Text size="small" type="tertiary">{t('projects.knowledge.truncated')}</Text>}
                        </article>
                    ))}
                    <div className="project-knowledge-row">
                        <Text strong>{t('projects.knowledge.folders')} · {folders.length}</Text>
                        {editable && <Button icon={<IconPlus aria-hidden="true" />} disabled={blocked} onClick={() => setPicker('')}>
                            {t('projects.knowledge.addFolder')}
                        </Button>}
                    </div>
                    {!folders.length && <Text type="tertiary">{t('projects.knowledge.noFolders')}</Text>}
                    {folders.map(({ category, count, missing }) => (
                        <div className="project-knowledge-row project-knowledge-folder" key={category}>
                            <div className="project-knowledge-source">
                                <Text strong><IconFolder aria-hidden="true" /> {category}</Text>
                                {missing
                                    ? <Text type="warning">{t('projects.knowledge.missing')}</Text>
                                    : <Text size="small" type="tertiary">{t('projects.knowledge.count', { count })}</Text>}
                            </div>
                            <Space wrap>
                                {!missing && <Button theme="borderless" size="small" disabled={blocked} onClick={() => setPicker(category)}>
                                    {t('projects.knowledge.browse')}
                                </Button>}
                                {editable && <Button theme="borderless" type="tertiary" size="small" disabled={blocked}
                                    onClick={() => save({ ...initial, categories: toggle(initial.categories, category) })}>
                                    {t('projects.knowledge.unlink')}
                                </Button>}
                            </Space>
                        </div>
                    ))}
                    {picker !== null && <KnowledgePicker initialCategory={picker} initial={initial} data={data}
                        editable={editable} saving={saving} conflict={conflict} error={saveBanner} onSave={save}
                        onClose={() => { if (!saving) setPicker(null); }} onView={setView} />}
                    {view && <DocumentDrawer key={view.id} item={view} onClose={() => setView(null)} />}
                </>
            )}
        </SectionCard>
    );
}
