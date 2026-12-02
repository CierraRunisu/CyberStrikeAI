import { useEffect, useState } from 'react';
import { Input, TextArea } from '@douyinfe/semi-ui';
import { Drawer, ErrorBanner, toastError } from '../../components/ui';
import { useT } from '../../lib/i18n';
import { api } from '../../lib/http';
import { getContent } from './api';

export default function FileEditor({ item, rename, onSaved, onClose }) {
    const t = useT();
    const [value, setValue] = useState(rename ? item.name : '');
    const [revision, setRevision] = useState(undefined);
    const [ready, setReady] = useState(rename);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState(null);
    useEffect(() => {
        if (rename) return;
        let active = true;
        getContent(item.relativePath).then(result => {
            if (active && typeof result?.content === 'string') {
                if (result.content.includes('\0')) throw new Error(t('chatFilesPage.editBinaryHint'));
                setRevision(result.revision);
                setValue(result.content);
                setReady(true);
            }
        }).catch(err => { if (active) setError(err); });
        return () => { active = false; };
    }, [item.relativePath, rename, t]);

    const save = async () => {
        if (!ready || saving) return;
        setSaving(true);
        try {
            const path = item.relativePath;
            if (rename) await api.put('/chat-uploads/rename', { path, newName: value.trim(), noReplace: true });
            else await api.put('/chat-uploads/content', { path, content: value, revision });
            onSaved();
        } catch (err) {
            toastError(err);
        } finally {
            setSaving(false);
        }
    };
    const invalid = rename && (!value.trim() || value.trim() === item.name || ['.', '..'].includes(value.trim()) || /[\\/]/.test(value));
    return (
        <Drawer visible title={t(rename ? 'chatFilesPage.renameTitle' : 'chatFilesPage.editTitle')}
            onCancel={() => { if (!saving) onClose(); }} onOk={save} confirmLoading={saving}
            okText={t('common.save')} okButtonProps={{ disabled: !ready || invalid }}>
            <p>{item.relativePath}</p>
            <ErrorBanner error={error} />
            {rename
                ? <Input aria-label={t('chatFilesPage.newFileName')} value={value} onChange={setValue} />
                : <TextArea aria-label={t('chatFilesPage.editTitle')} rows={16} value={value} disabled={!ready || saving} onChange={setValue} />}
        </Drawer>
    );
}
