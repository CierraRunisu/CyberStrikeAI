package flywheel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/knowledge"
	"cyberstrike-ai/internal/skillpackage"

	"go.uber.org/zap"
)

// PublishResult reports the published global artifact and revision handle.
type PublishResult struct {
	Candidate   *database.FlywheelCandidate `json:"candidate"`
	Revision    *database.FlywheelRevision  `json:"revision"`
	Indexed     bool                        `json:"indexed"`
	IndexNotice string                      `json:"index_notice,omitempty"`
}

// UpdateCandidateDraft allows a human reviewer to edit a draft candidate while re-enforcing deterministic redaction.
func (s *Service) UpdateCandidateDraft(candidateID, category, slug, title, summary, content string) (*database.FlywheelCandidate, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("飞轮服务未初始化")
	}
	cur, err := s.db.GetFlywheelCandidate(candidateID)
	if err != nil {
		return nil, err
	}
	scope := LoadProjectRedactionScope(s.db, cur.SourceProjectID)
	sanContent, rep := SanitizeArtifact(firstNonEmpty(content, cur.SanitizedContent), scope)
	sanTitle, tRep := SanitizeArtifact(firstNonEmpty(title, cur.Title), scope)
	sanSummary, sRep := SanitizeArtifact(firstNonEmpty(summary, cur.Summary), scope)
	mergeRedactionReport(&rep, tRep)
	mergeRedactionReport(&rep, sRep)

	finalSlug := normalizeSkillSlug(firstNonEmpty(slug, cur.Slug), sanTitle, "playbook")
	if cur.TargetKind == database.FlywheelTargetSkill {
		sanContent = ensureValidSkillMarkdown(finalSlug, sanSummary, sanContent, nil, nil)
		sanContent, rep = SanitizeArtifact(sanContent, scope)
	}
	repJSON, _ := json.Marshal(rep)
	return s.db.UpdateFlywheelCandidateDraft(
		cur.ID,
		firstNonEmpty(category, cur.Category),
		finalSlug,
		sanTitle,
		sanSummary,
		sanContent,
		rep.Passed,
		string(repJSON),
		cur.TaxonomyJSON,
		cur.TechTagsJSON,
	)
}

// PublishCandidate promotes a redaction-verified candidate into the global Knowledge Base (with single-item incremental indexing)
// or into the Agent Skills directory (validated for Pi native progressive skill loading), saving a rollback snapshot first.
func (s *Service) PublishCandidate(ctx context.Context, candidateID, reviewerUserID, reviewNote string) (*PublishResult, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("飞轮服务未初始化")
	}
	cand, err := s.db.GetFlywheelCandidate(candidateID)
	if err != nil {
		return nil, err
	}
	if cand.Status == database.FlywheelStatusPublished {
		rev, _ := s.db.GetFlywheelRevision(cand.PublishedRevisionID)
		return &PublishResult{Candidate: cand, Revision: rev}, nil
	}

	// Re-verify deterministic zero-leakage gate right before global write.
	scope := LoadProjectRedactionScope(s.db, cand.SourceProjectID)
	verifiedContent, rep := SanitizeArtifact(cand.SanitizedContent, scope)
	if !rep.Passed || !cand.RedactionPassed {
		return nil, fmt.Errorf("脱敏安全门禁未通过（存在疑似源项目目标或凭据残留），请先在草稿中清除敏感字段后再发布")
	}

	switch cand.TargetKind {
	case database.FlywheelTargetKnowledge:
		return s.publishKnowledgeCandidate(ctx, cand, verifiedContent, reviewerUserID, reviewNote)
	case database.FlywheelTargetSkill:
		return s.publishSkillCandidate(cand, verifiedContent, reviewerUserID, reviewNote)
	default:
		return nil, fmt.Errorf("不支持直接全局发布的候选类型: %s", cand.TargetKind)
	}
}

func (s *Service) publishKnowledgeCandidate(ctx context.Context, cand *database.FlywheelCandidate, content, reviewerUserID, reviewNote string) (*PublishResult, error) {
	kbMgr, kbIdx := s.knowledgeBackend()
	if kbMgr == nil {
		return nil, fmt.Errorf("知识库管理器未启用，请先在配置中开启 knowledge.enabled")
	}
	category := firstNonEmpty(cand.Category, "Flywheel Playbooks")
	title := strings.TrimSpace(cand.Title)
	if title == "" {
		return nil, fmt.Errorf("知识项标题不能为空")
	}

	var existing *knowledge.KnowledgeItem
	if strings.TrimSpace(cand.TargetID) != "" {
		existing, _ = kbMgr.GetItem(cand.TargetID)
	}
	if existing == nil {
		// Check if an item with the same (category, title) already exists to update cleanly rather than duplicating.
		if items, err := kbMgr.GetItems(category); err == nil {
			for _, it := range items {
				if it != nil && strings.EqualFold(strings.TrimSpace(it.Title), title) {
					existing = it
					break
				}
			}
		}
	}

	var item *knowledge.KnowledgeItem
	var err error
	revDraft := &database.FlywheelRevision{
		CandidateID:      cand.ID,
		TargetKind:       database.FlywheelTargetKnowledge,
		PublishedContent: content,
		PublishedSHA256:  sha256Hex(content),
		ActorUserID:      reviewerUserID,
	}

	if existing != nil {
		revDraft.ExistedBefore = true
		revDraft.PreviousTitle = existing.Title
		revDraft.PreviousCategory = existing.Category
		revDraft.PreviousContent = existing.Content
		revDraft.TargetPath = existing.FilePath
		item, err = kbMgr.UpdateItem(existing.ID, category, title, content)
	} else {
		item, err = kbMgr.CreateItem(category, title, content)
	}
	if err != nil {
		return nil, fmt.Errorf("写入知识库失败: %w", err)
	}
	revDraft.TargetID = item.ID
	if revDraft.TargetPath == "" {
		revDraft.TargetPath = item.FilePath
	}

	rev, err := s.db.CreateFlywheelRevision(revDraft)
	if err != nil {
		return nil, err
	}
	if err := s.db.MarkFlywheelCandidatePublished(cand.ID, item.ID, rev.ID, reviewerUserID, reviewNote); err != nil {
		return nil, err
	}
	_, _ = s.db.RecordFlywheelItemFeedback("knowledge", item.ID, item.Title, "", "")

	indexed := false
	indexNotice := ""
	if kbIdx != nil {
		if idxErr := kbIdx.IndexItem(ctx, item.ID); idxErr != nil {
			indexNotice = "知识文件已入库，但单篇向量增量索引暂未完成（可稍后在知识库重建索引）: " + idxErr.Error()
			s.logger.Warn("飞轮知识项单篇向量索引失败", zap.String("itemId", item.ID), zap.Error(idxErr))
		} else {
			indexed = true
		}
	} else {
		indexNotice = "嵌入索引器未配置，已保存 Markdown 知识正文"
	}

	updatedCand, _ := s.db.GetFlywheelCandidate(cand.ID)
	return &PublishResult{
		Candidate:   updatedCand,
		Revision:    rev,
		Indexed:     indexed,
		IndexNotice: indexNotice,
	}, nil
}

func (s *Service) publishSkillCandidate(cand *database.FlywheelCandidate, content, reviewerUserID, reviewNote string) (*PublishResult, error) {
	if s.skillsRoot == nil || strings.TrimSpace(s.skillsRoot()) == "" {
		return nil, fmt.Errorf("Skills 目录未配置")
	}
	root := s.skillsRoot()
	slug := normalizeSkillSlug(cand.Slug, cand.Title, "playbook")
	content = ensureValidSkillMarkdown(slug, cand.Summary, content, nil, nil)
	if err := skillpackage.ValidateSkillMDPackage([]byte(content), slug); err != nil {
		return nil, fmt.Errorf("SKILL.md 规范校验失败: %w", err)
	}

	skillDir := skillpackage.SkillDir(root, slug)
	mdPath := filepath.Join(skillDir, "SKILL.md")

	revDraft := &database.FlywheelRevision{
		CandidateID:      cand.ID,
		TargetKind:       database.FlywheelTargetSkill,
		TargetID:         slug,
		TargetPath:       mdPath,
		PublishedContent: content,
		PublishedSHA256:  sha256Hex(content),
		ActorUserID:      reviewerUserID,
	}
	if prevBytes, readErr := os.ReadFile(mdPath); readErr == nil {
		revDraft.ExistedBefore = true
		revDraft.PreviousContent = string(prevBytes)
	}

	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		return nil, fmt.Errorf("创建 Skill 目录失败: %w", err)
	}
	if err := writeFileAtomic(mdPath, []byte(content), 0o644); err != nil {
		return nil, fmt.Errorf("写入 SKILL.md 失败: %w", err)
	}

	rev, err := s.db.CreateFlywheelRevision(revDraft)
	if err != nil {
		return nil, err
	}
	if err := s.db.MarkFlywheelCandidatePublished(cand.ID, slug, rev.ID, reviewerUserID, reviewNote); err != nil {
		return nil, err
	}
	_, _ = s.db.RecordFlywheelItemFeedback("skill", slug, cand.Title, "", "")

	updatedCand, _ := s.db.GetFlywheelCandidate(cand.ID)
	return &PublishResult{
		Candidate: updatedCand,
		Revision:  rev,
		Indexed:   true,
	}, nil
}

// RollbackRevision restores the pre-publish Knowledge item or SKILL.md (or deletes newly created files if none existed prior).
func (s *Service) RollbackRevision(ctx context.Context, revisionID string) (*database.FlywheelRevision, error) {
	if s == nil || s.db == nil {
		return nil, fmt.Errorf("飞轮服务未初始化")
	}
	rev, err := s.db.GetFlywheelRevision(revisionID)
	if err != nil {
		return nil, err
	}
	if rev.RolledBack {
		return rev, nil
	}

	switch rev.TargetKind {
	case database.FlywheelTargetKnowledge:
		kbMgr, kbIdx := s.knowledgeBackend()
		if kbMgr == nil {
			return nil, fmt.Errorf("知识库管理器未启用")
		}
		if rev.ExistedBefore {
			if _, err := kbMgr.UpdateItem(rev.TargetID, rev.PreviousCategory, rev.PreviousTitle, rev.PreviousContent); err != nil {
				return nil, fmt.Errorf("恢复上一版知识条目失败: %w", err)
			}
			if kbIdx != nil {
				_ = kbIdx.IndexItem(ctx, rev.TargetID)
			}
		} else {
			if err := kbMgr.DeleteItem(rev.TargetID); err != nil && !strings.Contains(err.Error(), "不存在") {
				return nil, fmt.Errorf("回滚删除知识条目失败: %w", err)
			}
		}
	case database.FlywheelTargetSkill:
		if s.skillsRoot == nil || strings.TrimSpace(s.skillsRoot()) == "" {
			return nil, fmt.Errorf("Skills 目录未配置")
		}
		skillDir := skillpackage.SkillDir(s.skillsRoot(), rev.TargetID)
		mdPath := filepath.Join(skillDir, "SKILL.md")
		if rev.ExistedBefore {
			if err := os.MkdirAll(skillDir, 0o755); err != nil {
				return nil, err
			}
			if err := writeFileAtomic(mdPath, []byte(rev.PreviousContent), 0o644); err != nil {
				return nil, fmt.Errorf("恢复上一版 SKILL.md 失败: %w", err)
			}
		} else {
			if err := os.RemoveAll(skillDir); err != nil {
				return nil, fmt.Errorf("回滚移除新增 Skill 目录失败: %w", err)
			}
		}
	default:
		return nil, fmt.Errorf("不支持回滚的目标类型: %s", rev.TargetKind)
	}

	if err := s.db.MarkFlywheelRevisionRolledBack(rev.ID); err != nil {
		return nil, err
	}
	return s.db.GetFlywheelRevision(rev.ID)
}

func writeFileAtomic(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".flywheel-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
