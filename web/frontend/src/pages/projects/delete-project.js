import { api } from '../../lib/http';
import { confirmAction, toastError, toastSuccess, toastWarning } from '../../components/ui';

export function confirmProjectDeletion(t, project, onDeleted) {
    const name = project.name || project.id;
    confirmAction({
        title: t('projects.deleteProject', null, '删除项目'),
        content: t('projects.confirmDeleteProject', { name },
            `永久删除「${name}」及其全部会话、漏洞、深度测评、资产、项目记忆和服务器文件？此操作无法撤销。`),
        okText: t('projects.deletePermanently', null, '永久删除'),
        cancelText: t('common.cancel', null, '取消'),
        onOk: async () => {
            try {
                const result = await api.del(`/projects/${encodeURIComponent(project.id)}`);
                if (result?.cleanup_pending) {
                    toastWarning(t('projects.cleanupPending', null, '项目记录已删除，服务器将自动重试文件清理。'));
                } else {
                    toastSuccess(t('projects.projectDeleted', null, '项目已永久删除'));
                }
                onDeleted(project.id);
            } catch (error) {
                toastError(error, t('projects.deleteFailed', null, '删除失败'));
            }
        }
    });
}
