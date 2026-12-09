package handler

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cyberstrike-ai/internal/backup"
	"cyberstrike-ai/internal/maintenance"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

func (h *OperationsHandler) BackupStatus(c *gin.Context) {
	c.JSON(200, gin.H{"format": 1, "roots": backup.Roots(h.Config.config, h.Config.configPath), "external_secret_key": os.Getenv("CSAI_SECRET_KEY") != "", "restore_mode": "offline", "maintenance": maintenance.Active()})
}
func backupStagingDir(configPath string) (string, error) {
	root := filepath.Join(filepath.Dir(configPath), ".backups")
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", err
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	if entries, err := os.ReadDir(root); err == nil {
		for _, entry := range entries {
			if info, err := entry.Info(); err == nil && info.ModTime().Before(cutoff) {
				_ = os.RemoveAll(filepath.Join(root, entry.Name()))
			}
		}
	}
	return root, nil
}

func (h *OperationsHandler) BackupExport(c *gin.Context) {
	release, e := maintenance.Begin()
	if e != nil {
		c.JSON(409, gin.H{"error": e.Error()})
		return
	}
	defer release()
	for _, query := range []string{`SELECT count(*) FROM deep_assessments WHERE status IN ('running','pausing','cancelling','recovering','waiting_retry','waiting_progress')`, `SELECT count(*) FROM batch_task_queues WHERE status='running' OR schedule_enabled=1 AND schedule_mode='cron'`, `SELECT count(*) FROM agent_async_runs WHERE status='running'`, `SELECT count(*) FROM tool_executions WHERE status='running'`, `SELECT count(*) FROM workflow_runs WHERE status='running'`} {
		var n int
		if e = h.DB.QueryRow(query).Scan(&n); e != nil {
			c.JSON(500, gin.H{"error": "无法确认实例是否空闲"})
			return
		}
		if n > 0 {
			c.JSON(409, gin.H{"error": "请先暂停正在执行的任务并关闭定时任务，再导出备份"})
			return
		}
	}
	h.Config.mu.RLock()
	defer h.Config.mu.RUnlock()
	stagingRoot, e := backupStagingDir(h.Config.configPath)
	if e != nil {
		c.JSON(500, gin.H{"error": "无法准备备份暂存目录"})
		return
	}
	file, e := os.CreateTemp(stagingRoot, "export-*.tar.gz")
	if e != nil {
		c.JSON(500, gin.H{"error": "无法创建备份"})
		return
	}
	defer os.Remove(file.Name())
	manifest, e := backup.Export(c.Request.Context(), h.Config.config, h.Config.configPath, file)
	file.Close()
	if e != nil {
		c.JSON(500, gin.H{"error": "生成备份失败: " + e.Error()})
		return
	}
	h.record(c, "backup_export", "导出实例备份", gin.H{"files": len(manifest.Entries)})
	c.FileAttachment(file.Name(), "csai-backup-"+time.Now().Format("20060102-150405")+".tar.gz")
}
func (h *OperationsHandler) BackupInspect(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 50<<30)
	file, e := c.FormFile("file")
	if e != nil {
		c.JSON(400, gin.H{"error": "请选择 tar.gz 备份文件"})
		return
	}
	src, e := file.Open()
	if e != nil {
		c.JSON(400, gin.H{"error": "无法打开备份"})
		return
	}
	defer src.Close()
	root, e := backupStagingDir(h.Config.configPath)
	if e != nil {
		c.JSON(500, gin.H{"error": "无法准备备份目录"})
		return
	}
	path := filepath.Join(root, uuid.NewString()+".tar.gz")
	dst, createErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if createErr != nil {
		c.JSON(500, gin.H{"error": "保存备份失败"})
		return
	}
	_, e = io.Copy(dst, src)
	closeErr := dst.Close()
	if e == nil {
		e = closeErr
	}
	if e != nil {
		c.JSON(500, gin.H{"error": "保存备份失败"})
		return
	}
	stage, e := os.MkdirTemp(root, "inspect-")
	if e != nil {
		os.Remove(path)
		c.JSON(500, gin.H{"error": "无法验证备份"})
		return
	}
	defer os.RemoveAll(stage)
	verify, e := os.Open(path)
	if e != nil {
		c.JSON(500, gin.H{"error": "打开备份失败"})
		return
	}
	defer verify.Close()
	manifest, e := backup.Stage(c.Request.Context(), verify, stage)
	if e != nil {
		os.Remove(path)
		c.JSON(400, gin.H{"error": "备份校验失败: " + e.Error()})
		return
	}
	h.record(c, "backup_inspect", "校验待恢复备份", gin.H{"files": len(manifest.Entries)})
	c.JSON(200, gin.H{"manifest": manifest, "staged_path": path, "instructions": fmt.Sprintf("停止 CSAI 后，在部署目录执行 ./cyberstrike-ai -config %s -restore-backup %s；完成后正常启动。恢复不会自动开始任务。", shellArg(h.Config.configPath), shellArg(path))})
}

func shellArg(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }
