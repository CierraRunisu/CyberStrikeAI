package database

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrFlywheelCandidateNotFound = errors.New("飞轮候选条目不存在")
	ErrFlywheelRevisionNotFound  = errors.New("飞轮版本记录不存在")
	ErrFlywheelEvalCaseNotFound  = errors.New("飞轮评测用例不存在")
	ErrFlywheelEvalRunNotFound   = errors.New("飞轮评测记录不存在")
)

const (
	FlywheelTargetKnowledge     = "knowledge"
	FlywheelTargetSkill         = "skill"
	FlywheelTargetLessonUpgrade = "lesson_upgrade"

	FlywheelStatusDraft      = "draft"
	FlywheelStatusPublished  = "published"
	FlywheelStatusRejected   = "rejected"
	FlywheelStatusRolledBack = "rolled_back"

	FlywheelHealthHealthy     = "healthy"
	FlywheelHealthBoosted     = "boosted"
	FlywheelHealthNeedsReview = "needs_review"
	FlywheelHealthDeprecated  = "deprecated"

	FlywheelToolProductive  = "productive"
	FlywheelToolBenignEmpty = "benign_empty"
	FlywheelToolWAFBlocked  = "waf_blocked"
	FlywheelToolTimeout     = "timeout"
	FlywheelToolExecError   = "exec_error"
)

// FlywheelCandidate represents a sanitized knowledge card, skill draft, or lesson upgrade.
type FlywheelCandidate struct {
	ID                    string    `json:"id"`
	SourceKind            string    `json:"source_kind"`
	SourceProjectID       string    `json:"source_project_id,omitempty"`
	SourceVulnerabilityID string    `json:"source_vulnerability_id,omitempty"`
	SourceConversationID  string    `json:"source_conversation_id,omitempty"`
	SourceAssessmentID    string    `json:"source_assessment_id,omitempty"`
	OwnerUserID           string    `json:"owner_user_id,omitempty"`
	TargetKind            string    `json:"target_kind"`
	TargetID              string    `json:"target_id,omitempty"`
	VerdictPolarity       string    `json:"verdict_polarity"`
	Category              string    `json:"category"`
	Slug                  string    `json:"slug"`
	Title                 string    `json:"title"`
	Summary               string    `json:"summary"`
	SanitizedContent      string    `json:"sanitized_content"`
	RedactionPassed       bool      `json:"redaction_passed"`
	RedactionReportJSON   string    `json:"redaction_report_json"`
	TaxonomyJSON          string    `json:"taxonomy_json"`
	TechTagsJSON          string    `json:"tech_tags_json"`
	ConfidenceScore       float64   `json:"confidence_score"`
	DedupeHash            string    `json:"dedupe_hash,omitempty"`
	Status                string    `json:"status"`
	ReviewerUserID        string    `json:"reviewer_user_id,omitempty"`
	ReviewNote            string    `json:"review_note,omitempty"`
	PublishedRevisionID   string    `json:"published_revision_id,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// FlywheelCandidateFilter filters candidate queries.
type FlywheelCandidateFilter struct {
	Status     string
	TargetKind string
	ProjectID  string
	Search     string
	Limit      int
	Offset     int
}

// FlywheelRevision stores a pre-publish snapshot enabling one-click rollback.
type FlywheelRevision struct {
	ID               string     `json:"id"`
	CandidateID      string     `json:"candidate_id"`
	TargetKind       string     `json:"target_kind"`
	TargetID         string     `json:"target_id"`
	TargetPath       string     `json:"target_path"`
	ExistedBefore    bool       `json:"existed_before"`
	PreviousTitle    string     `json:"previous_title,omitempty"`
	PreviousCategory string     `json:"previous_category,omitempty"`
	PreviousContent  string     `json:"previous_content,omitempty"`
	PublishedContent string     `json:"published_content,omitempty"`
	PublishedSHA256  string     `json:"published_sha256"`
	RolledBack       bool       `json:"rolled_back"`
	ActorUserID      string     `json:"actor_user_id,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	RolledBackAt     *time.Time `json:"rolled_back_at,omitempty"`
}

// FlywheelItemMetric summarizes Bayesian utility and health for one knowledge item, skill, or lesson.
type FlywheelItemMetric struct {
	ItemKind          string     `json:"item_kind"`
	ItemID            string     `json:"item_id"`
	Title             string     `json:"title"`
	Exposures         int        `json:"exposures"`
	ConfirmedOutcomes int        `json:"confirmed_outcomes"`
	FPOutcomes        int        `json:"fp_outcomes"`
	ManualUpvotes     int        `json:"manual_upvotes"`
	ManualDownvotes   int        `json:"manual_downvotes"`
	UtilityScore      float64    `json:"utility_score"`
	HealthStatus      string     `json:"health_status"`
	ManualOverride    string     `json:"manual_override,omitempty"`
	LastOutcomeAt     *time.Time `json:"last_outcome_at,omitempty"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// FlywheelToolRoutingStat aggregates empirical tool performance for a sanitized tech/WAF fingerprint.
type FlywheelToolRoutingStat struct {
	TechFingerprint string  `json:"tech_fingerprint"`
	ToolName        string  `json:"tool_name"`
	TotalCalls      int     `json:"total_calls"`
	ProductiveCalls int     `json:"productive_calls"`
	BenignEmpty     int     `json:"benign_empty"`
	WAFBlockedCalls int     `json:"waf_blocked_calls"`
	TimeoutCalls    int     `json:"timeout_calls"`
	ExecErrorCalls  int     `json:"exec_error_calls"`
	AvgDurationMS   int64   `json:"avg_duration_ms"`
	ProductiveRate  float64 `json:"productive_rate"`
	FrictionRate    float64 `json:"friction_rate"`
	Disabled        bool    `json:"disabled"`
	CustomHint      string  `json:"custom_hint,omitempty"`
}

// FlywheelDataset records an exported SFT or DPO dataset snapshot.
type FlywheelDataset struct {
	ID             string    `json:"id"`
	Kind           string    `json:"kind"`
	Format         string    `json:"format"`
	RecordCount    int       `json:"record_count"`
	RedactedTokens int       `json:"redacted_tokens"`
	FilterJSON     string    `json:"filter_json"`
	OwnerUserID    string    `json:"owner_user_id,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// FlywheelEvalFixture represents one mocked tool execution in an offline replay evaluation case.
type FlywheelEvalFixture struct {
	ToolName   string `json:"tool_name"`
	ArgsMatch  string `json:"args_match,omitempty"`
	OutputText string `json:"output_text"`
	IsError    bool   `json:"is_error,omitempty"`
}

// FlywheelEvalCase stores a zero-network sanitized replay benchmark case.
type FlywheelEvalCase struct {
	ID                    string    `json:"id"`
	Title                 string    `json:"title"`
	SourceProjectID       string    `json:"source_project_id,omitempty"`
	SourceVulnerabilityID string    `json:"source_vulnerability_id,omitempty"`
	SourceConversationID  string    `json:"source_conversation_id,omitempty"`
	SourceAssessmentID    string    `json:"source_assessment_id,omitempty"`
	VulnerabilityType     string    `json:"vulnerability_type"`
	ExpectedVerdict       string    `json:"expected_verdict"`
	TechTagsJSON          string    `json:"tech_tags_json"`
	PromptText            string    `json:"prompt_text"`
	FixturesJSON          string    `json:"fixtures_json"`
	LadderCheckpointsJSON string    `json:"ladder_checkpoints_json"`
	RedactionReportJSON   string    `json:"redaction_report_json"`
	OwnerUserID           string    `json:"owner_user_id,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// FlywheelEvalRun stores aggregate scorecard metrics for one offline evaluation run.
type FlywheelEvalRun struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	AIChannelID          string     `json:"ai_channel_id"`
	ModelLabel           string     `json:"model_label"`
	FlywheelEnabled      bool       `json:"flywheel_enabled"`
	Status               string     `json:"status"`
	CaseCount            int        `json:"case_count"`
	TPCount              int        `json:"tp_count"`
	TNCount              int        `json:"tn_count"`
	FPCount              int        `json:"fp_count"`
	FNCount              int        `json:"fn_count"`
	RecallRate           float64    `json:"recall_rate"`
	FPRejectionRate      float64    `json:"fp_rejection_rate"`
	AvgTurns             float64    `json:"avg_turns"`
	AvgTokens            float64    `json:"avg_tokens"`
	AvgCapabilityScore   float64    `json:"avg_capability_score"`
	TierDistributionJSON string     `json:"tier_distribution_json"`
	TotalDurationMS      int64      `json:"total_duration_ms"`
	DetailsJSON          string     `json:"details_json"`
	ErrorMessage         string     `json:"error_message,omitempty"`
	OwnerUserID          string     `json:"owner_user_id,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	CompletedAt          *time.Time `json:"completed_at,omitempty"`
}

// FlywheelTrendPoint summarizes period-over-period quality and token efficiency metrics.
type FlywheelTrendPoint struct {
	Period           string  `json:"period"`
	ConfirmedCount   int     `json:"confirmed_count"`
	FalsePosCount    int     `json:"false_positive_count"`
	PrecisionRate    float64 `json:"precision_rate"`
	AvgTokensPerFind float64 `json:"avg_tokens_per_finding"`
}

// FlywheelOverviewStats renders the top-level Data Flywheel dashboard summary.
type FlywheelOverviewStats struct {
	DraftCandidates          int                  `json:"draft_candidates"`
	PublishedCandidates      int                  `json:"published_candidates"`
	RejectedCandidates       int                  `json:"rejected_candidates"`
	BoostedItems             int                  `json:"boosted_items"`
	NeedsReviewItems         int                  `json:"needs_review_items"`
	ActiveFingerprints       int                  `json:"active_fingerprints"`
	TrackedToolOutcomes      int                  `json:"tracked_tool_outcomes"`
	EvalCaseCount            int                  `json:"eval_case_count"`
	EvalRunCount             int                  `json:"eval_run_count"`
	DatasetExportCount       int                  `json:"dataset_export_count"`
	ConfirmedFindings        int                  `json:"confirmed_findings"`
	FalsePosFindings         int                  `json:"false_positive_findings"`
	OverallPrecisionRate     float64              `json:"overall_precision_rate"`
	InitialBackfillCompleted bool                 `json:"initial_backfill_completed"`
	LastBackfillAt           *time.Time           `json:"last_backfill_at,omitempty"`
	TopItems                 []FlywheelItemMetric `json:"top_items"`
	ReviewItems              []FlywheelItemMetric `json:"review_items"`
	Trends                   []FlywheelTrendPoint `json:"trends"`
}

func normalizeJSONOrDefault(raw, fallback string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !json.Valid([]byte(s)) {
		return fallback
	}
	return s
}

// UpsertFlywheelCandidate inserts a new candidate or refreshes an existing draft sharing the same dedupe_hash.
func (db *DB) UpsertFlywheelCandidate(c *FlywheelCandidate) (*FlywheelCandidate, error) {
	if db == nil || c == nil {
		return nil, fmt.Errorf("candidate 不能为空")
	}
	title := strings.TrimSpace(c.Title)
	content := strings.TrimSpace(c.SanitizedContent)
	if title == "" || content == "" {
		return nil, fmt.Errorf("候选标题与脱敏正文不能为空")
	}
	targetKind := strings.TrimSpace(c.TargetKind)
	switch targetKind {
	case FlywheelTargetKnowledge, FlywheelTargetSkill, FlywheelTargetLessonUpgrade:
	default:
		return nil, fmt.Errorf("不支持的 target_kind: %s", targetKind)
	}
	polarity := strings.TrimSpace(c.VerdictPolarity)
	if polarity != "positive" && polarity != "negative" && polarity != "caution" {
		polarity = "positive"
	}
	status := strings.TrimSpace(c.Status)
	if status == "" {
		status = FlywheelStatusDraft
	}
	now := time.Now().UTC()
	c.RedactionReportJSON = normalizeJSONOrDefault(c.RedactionReportJSON, "{}")
	c.TaxonomyJSON = normalizeJSONOrDefault(c.TaxonomyJSON, "{}")
	c.TechTagsJSON = normalizeJSONOrDefault(c.TechTagsJSON, "[]")
	c.VerdictPolarity = polarity
	c.Status = status

	if c.DedupeHash != "" {
		var existingID, existingStatus string
		err := db.QueryRow(`SELECT id, status FROM flywheel_candidates WHERE dedupe_hash = ? ORDER BY updated_at DESC LIMIT 1`, c.DedupeHash).
			Scan(&existingID, &existingStatus)
		if err == nil {
			if existingStatus == FlywheelStatusPublished {
				return db.GetFlywheelCandidate(existingID)
			}
			if existingStatus == FlywheelStatusDraft {
				_, upErr := db.Exec(`UPDATE flywheel_candidates SET
					category=?, slug=?, title=?, summary=?, sanitized_content=?,
					redaction_passed=?, redaction_report_json=?, taxonomy_json=?, tech_tags_json=?,
					confidence_score=?, updated_at=?
					WHERE id=?`,
					strings.TrimSpace(c.Category), strings.TrimSpace(c.Slug), title, strings.TrimSpace(c.Summary), content,
					boolToInt(c.RedactionPassed), c.RedactionReportJSON, c.TaxonomyJSON, c.TechTagsJSON,
					c.ConfidenceScore, now, existingID)
				if upErr != nil {
					return nil, upErr
				}
				return db.GetFlywheelCandidate(existingID)
			}
		}
	}

	if strings.TrimSpace(c.ID) == "" {
		c.ID = uuid.NewString()
	}
	_, err := db.Exec(`INSERT INTO flywheel_candidates (
		id, source_kind, source_project_id, source_vulnerability_id, source_conversation_id, source_assessment_id,
		owner_user_id, target_kind, target_id, verdict_polarity, category, slug, title, summary, sanitized_content,
		redaction_passed, redaction_report_json, taxonomy_json, tech_tags_json, confidence_score, dedupe_hash,
		status, reviewer_user_id, review_note, published_revision_id, created_at, updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, strings.TrimSpace(c.SourceKind), strings.TrimSpace(c.SourceProjectID),
		strings.TrimSpace(c.SourceVulnerabilityID), strings.TrimSpace(c.SourceConversationID), strings.TrimSpace(c.SourceAssessmentID),
		strings.TrimSpace(c.OwnerUserID), targetKind, strings.TrimSpace(c.TargetID), polarity,
		strings.TrimSpace(c.Category), strings.TrimSpace(c.Slug), title, strings.TrimSpace(c.Summary), content,
		boolToInt(c.RedactionPassed), c.RedactionReportJSON, c.TaxonomyJSON, c.TechTagsJSON, c.ConfidenceScore,
		strings.TrimSpace(c.DedupeHash), status, strings.TrimSpace(c.ReviewerUserID), strings.TrimSpace(c.ReviewNote),
		strings.TrimSpace(c.PublishedRevisionID), now, now)
	if err != nil {
		return nil, err
	}
	return db.GetFlywheelCandidate(c.ID)
}

func scanFlywheelCandidate(scanner interface{ Scan(...any) error }) (*FlywheelCandidate, error) {
	var item FlywheelCandidate
	var redactionPassed int
	var createdAt, updatedAt string
	err := scanner.Scan(
		&item.ID, &item.SourceKind, &item.SourceProjectID, &item.SourceVulnerabilityID, &item.SourceConversationID, &item.SourceAssessmentID,
		&item.OwnerUserID, &item.TargetKind, &item.TargetID, &item.VerdictPolarity, &item.Category, &item.Slug, &item.Title, &item.Summary,
		&item.SanitizedContent, &redactionPassed, &item.RedactionReportJSON, &item.TaxonomyJSON, &item.TechTagsJSON, &item.ConfidenceScore,
		&item.DedupeHash, &item.Status, &item.ReviewerUserID, &item.ReviewNote, &item.PublishedRevisionID, &createdAt, &updatedAt,
	)
	if err != nil {
		return nil, err
	}
	item.RedactionPassed = redactionPassed != 0
	item.CreatedAt = parseDBTime(createdAt)
	item.UpdatedAt = parseDBTime(updatedAt)
	return &item, nil
}

const flywheelCandidateColumns = `id, source_kind, source_project_id, source_vulnerability_id, source_conversation_id, source_assessment_id,
	owner_user_id, target_kind, target_id, verdict_polarity, category, slug, title, summary, sanitized_content,
	redaction_passed, redaction_report_json, taxonomy_json, tech_tags_json, confidence_score, dedupe_hash,
	status, reviewer_user_id, review_note, published_revision_id, created_at, updated_at`

func (db *DB) GetFlywheelCandidate(id string) (*FlywheelCandidate, error) {
	row := db.QueryRow(`SELECT `+flywheelCandidateColumns+` FROM flywheel_candidates WHERE id = ?`, strings.TrimSpace(id))
	c, err := scanFlywheelCandidate(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFlywheelCandidateNotFound
	}
	return c, err
}

// UserCanAccessFlywheelCandidate enforces strict source-resource isolation on unpublished drafts,
// while published sanitized global items are visible to any user with flywheel:read (with raw source IDs masked if unauthorized).
func (db *DB) UserCanAccessFlywheelCandidate(userID, scope string, c *FlywheelCandidate) (allowed bool, canReadSource bool) {
	if db == nil || c == nil {
		return false, false
	}
	if scope == RBACScopeAll {
		return true, true
	}
	canSource := false
	switch {
	case c.SourceProjectID != "":
		canSource = db.UserCanAccessResource(userID, scope, "project", c.SourceProjectID)
	case c.SourceVulnerabilityID != "":
		canSource = db.UserCanAccessResource(userID, scope, "vulnerability", c.SourceVulnerabilityID)
	case c.SourceAssessmentID != "":
		canSource = db.UserCanAccessResource(userID, scope, "deep_assessment", c.SourceAssessmentID)
	case c.SourceConversationID != "":
		canSource = db.UserCanAccessResource(userID, scope, "conversation", c.SourceConversationID)
	case c.OwnerUserID != "" && c.OwnerUserID == userID:
		canSource = true
	}
	if c.Status == FlywheelStatusPublished {
		return true, canSource
	}
	if c.OwnerUserID != "" && c.OwnerUserID == userID {
		return true, true
	}
	return canSource, canSource
}

func maskCandidateSourceIfUnauthorized(c *FlywheelCandidate, canReadSource bool) {
	if c == nil || canReadSource {
		return
	}
	c.SourceProjectID = ""
	c.SourceVulnerabilityID = ""
	c.SourceConversationID = ""
	c.SourceAssessmentID = ""
}

// ListFlywheelCandidates returns RBAC-filtered flywheel candidates and the total accessible count.
func (db *DB) ListFlywheelCandidates(filter FlywheelCandidateFilter, userID, scope string) ([]FlywheelCandidate, int, error) {
	var clauses []string
	var args []any
	if st := strings.TrimSpace(filter.Status); st != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, st)
	}
	if tk := strings.TrimSpace(filter.TargetKind); tk != "" {
		clauses = append(clauses, "target_kind = ?")
		args = append(args, tk)
	}
	if pid := strings.TrimSpace(filter.ProjectID); pid != "" {
		clauses = append(clauses, "source_project_id = ?")
		args = append(args, pid)
	}
	if q := strings.TrimSpace(filter.Search); q != "" {
		like := "%" + q + "%"
		clauses = append(clauses, "(title LIKE ? OR summary LIKE ? OR category LIKE ? OR sanitized_content LIKE ?)")
		args = append(args, like, like, like, like)
	}
	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}
	rows, err := db.Query(`SELECT `+flywheelCandidateColumns+` FROM flywheel_candidates`+where+` ORDER BY updated_at DESC, id ASC`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	limit := filter.Limit
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	offset := filter.Offset
	if offset < 0 {
		offset = 0
	}

	var matched []FlywheelCandidate
	total := 0
	for rows.Next() {
		item, scanErr := scanFlywheelCandidate(rows)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		allowed, canSource := db.UserCanAccessFlywheelCandidate(userID, scope, item)
		if !allowed {
			continue
		}
		maskCandidateSourceIfUnauthorized(item, canSource)
		if total >= offset && len(matched) < limit {
			matched = append(matched, *item)
		}
		total++
	}
	if matched == nil {
		matched = []FlywheelCandidate{}
	}
	return matched, total, rows.Err()
}

// UpdateFlywheelCandidateDraft updates editable fields and redaction results on a draft candidate.
func (db *DB) UpdateFlywheelCandidateDraft(id, category, slug, title, summary, content string, redactionPassed bool, redactionReportJSON, taxonomyJSON, techTagsJSON string) (*FlywheelCandidate, error) {
	id = strings.TrimSpace(id)
	cur, err := db.GetFlywheelCandidate(id)
	if err != nil {
		return nil, err
	}
	if cur.Status == FlywheelStatusPublished {
		return nil, fmt.Errorf("已发布的飞轮条目不可直接覆盖草稿，请生成新候选或先回滚版本")
	}
	_, err = db.Exec(`UPDATE flywheel_candidates SET
		category=?, slug=?, title=?, summary=?, sanitized_content=?,
		redaction_passed=?, redaction_report_json=?, taxonomy_json=?, tech_tags_json=?, updated_at=?
		WHERE id=?`,
		strings.TrimSpace(category), strings.TrimSpace(slug), strings.TrimSpace(title), strings.TrimSpace(summary), strings.TrimSpace(content),
		boolToInt(redactionPassed),
		normalizeJSONOrDefault(redactionReportJSON, cur.RedactionReportJSON),
		normalizeJSONOrDefault(taxonomyJSON, cur.TaxonomyJSON),
		normalizeJSONOrDefault(techTagsJSON, cur.TechTagsJSON),
		time.Now().UTC(), id)
	if err != nil {
		return nil, err
	}
	return db.GetFlywheelCandidate(id)
}

func (db *DB) MarkFlywheelCandidatePublished(candidateID, targetID, revisionID, reviewerUserID, note string) error {
	res, err := db.Exec(`UPDATE flywheel_candidates SET
		status=?, target_id=?, published_revision_id=?, reviewer_user_id=?, review_note=?, updated_at=?
		WHERE id=?`,
		FlywheelStatusPublished, strings.TrimSpace(targetID), strings.TrimSpace(revisionID),
		strings.TrimSpace(reviewerUserID), strings.TrimSpace(note), time.Now().UTC(), strings.TrimSpace(candidateID))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrFlywheelCandidateNotFound
	}
	return nil
}

func (db *DB) MarkFlywheelCandidateRejected(candidateID, reviewerUserID, note string) error {
	res, err := db.Exec(`UPDATE flywheel_candidates SET
		status=?, reviewer_user_id=?, review_note=?, updated_at=?
		WHERE id=?`,
		FlywheelStatusRejected, strings.TrimSpace(reviewerUserID), strings.TrimSpace(note), time.Now().UTC(), strings.TrimSpace(candidateID))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrFlywheelCandidateNotFound
	}
	return nil
}

func (db *DB) CreateFlywheelRevision(rev *FlywheelRevision) (*FlywheelRevision, error) {
	if db == nil || rev == nil {
		return nil, fmt.Errorf("revision 不能为空")
	}
	if strings.TrimSpace(rev.ID) == "" {
		rev.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO flywheel_revisions (
		id, candidate_id, target_kind, target_id, target_path, existed_before,
		previous_title, previous_category, previous_content, published_content, published_sha256,
		rolled_back, actor_user_id, created_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rev.ID, strings.TrimSpace(rev.CandidateID), strings.TrimSpace(rev.TargetKind), strings.TrimSpace(rev.TargetID),
		strings.TrimSpace(rev.TargetPath), boolToInt(rev.ExistedBefore),
		rev.PreviousTitle, rev.PreviousCategory, rev.PreviousContent, rev.PublishedContent,
		strings.TrimSpace(rev.PublishedSHA256), 0, strings.TrimSpace(rev.ActorUserID), now)
	if err != nil {
		return nil, err
	}
	return db.GetFlywheelRevision(rev.ID)
}

func (db *DB) GetFlywheelRevision(id string) (*FlywheelRevision, error) {
	var rev FlywheelRevision
	var existed, rolled int
	var createdAt string
	var rolledAt sql.NullString
	err := db.QueryRow(`SELECT id, candidate_id, target_kind, target_id, target_path, existed_before,
		previous_title, previous_category, previous_content, published_content, published_sha256,
		rolled_back, actor_user_id, created_at, rolled_back_at
		FROM flywheel_revisions WHERE id = ?`, strings.TrimSpace(id)).Scan(
		&rev.ID, &rev.CandidateID, &rev.TargetKind, &rev.TargetID, &rev.TargetPath, &existed,
		&rev.PreviousTitle, &rev.PreviousCategory, &rev.PreviousContent, &rev.PublishedContent, &rev.PublishedSHA256,
		&rolled, &rev.ActorUserID, &createdAt, &rolledAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFlywheelRevisionNotFound
	}
	if err != nil {
		return nil, err
	}
	rev.ExistedBefore = existed != 0
	rev.RolledBack = rolled != 0
	rev.CreatedAt = parseDBTime(createdAt)
	if rolledAt.Valid && strings.TrimSpace(rolledAt.String) != "" {
		t := parseDBTime(rolledAt.String)
		rev.RolledBackAt = &t
	}
	return &rev, nil
}

func (db *DB) MarkFlywheelRevisionRolledBack(revisionID string) error {
	now := time.Now().UTC()
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var candidateID string
	if err := tx.QueryRow(`SELECT candidate_id FROM flywheel_revisions WHERE id = ?`, strings.TrimSpace(revisionID)).Scan(&candidateID); errors.Is(err, sql.ErrNoRows) {
		return ErrFlywheelRevisionNotFound
	} else if err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE flywheel_revisions SET rolled_back = 1, rolled_back_at = ? WHERE id = ?`, now, strings.TrimSpace(revisionID)); err != nil {
		return err
	}
	if candidateID != "" {
		if _, err := tx.Exec(`UPDATE flywheel_candidates SET status = ?, updated_at = ? WHERE id = ?`, FlywheelStatusRolledBack, now, candidateID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ComputeFlywheelUtilityScore applies a Laplace/Bayesian-smoothed score in (0, 1) with gentle staleness decay.
func ComputeFlywheelUtilityScore(confirmed, fp, upvotes, downvotes int, lastOutcome *time.Time, manualOverride string) (score float64, health string) {
	const alpha0 = 2.0
	const beta0 = 2.0
	pos := alpha0 + float64(confirmed) + 0.6*float64(upvotes)
	neg := beta0 + 1.5*float64(fp) + 1.0*float64(downvotes)
	stalePenalty := 0.0
	if lastOutcome != nil && !lastOutcome.IsZero() {
		days := time.Since(*lastOutcome).Hours() / 24.0
		if days > 90 {
			stalePenalty = math.Min(1.5, (days-90)/120.0)
		}
	}
	score = pos / (pos + neg + stalePenalty)
	score = math.Round(score*10000) / 10000

	switch strings.TrimSpace(manualOverride) {
	case FlywheelHealthDeprecated, FlywheelHealthBoosted, FlywheelHealthNeedsReview, FlywheelHealthHealthy:
		return score, strings.TrimSpace(manualOverride)
	}
	switch {
	case (fp >= 2 && score < 0.40) || downvotes >= 2 && score < 0.38:
		health = FlywheelHealthNeedsReview
	case (confirmed >= 2 || upvotes >= 2) && score >= 0.62:
		health = FlywheelHealthBoosted
	default:
		health = FlywheelHealthHealthy
	}
	return score, health
}

// RecordFlywheelExposure records that a session/assessment consumed a knowledge item, skill, lesson, or routing profile.
func (db *DB) RecordFlywheelExposure(itemKind, itemID, title, projectID, conversationID, assessmentID string) error {
	if db == nil {
		return nil
	}
	itemKind = strings.TrimSpace(itemKind)
	itemID = strings.TrimSpace(itemID)
	if itemKind == "" || itemID == "" {
		return nil
	}
	now := time.Now().UTC()
	if projectID != "" || conversationID != "" || assessmentID != "" {
		var exists int
		_ = db.QueryRow(`SELECT COUNT(*) FROM flywheel_attributions
			WHERE item_kind=? AND item_id=? AND project_id=? AND conversation_id=? AND assessment_id=? AND outcome='exposed'`,
			itemKind, itemID, strings.TrimSpace(projectID), strings.TrimSpace(conversationID), strings.TrimSpace(assessmentID)).Scan(&exists)
		if exists > 0 {
			return nil
		}
	}
	if _, err := db.Exec(`INSERT INTO flywheel_attributions
		(item_kind, item_id, project_id, conversation_id, assessment_id, outcome, created_at, updated_at)
		VALUES (?,?,?,?,?,'exposed',?,?)`,
		itemKind, itemID, strings.TrimSpace(projectID), strings.TrimSpace(conversationID), strings.TrimSpace(assessmentID), now, now); err != nil {
		return err
	}
	_, err := db.Exec(`INSERT INTO flywheel_item_metrics (item_kind, item_id, title, exposures, updated_at)
		VALUES (?, ?, ?, 1, ?)
		ON CONFLICT(item_kind, item_id) DO UPDATE SET
			title = CASE WHEN excluded.title != '' THEN excluded.title ELSE flywheel_item_metrics.title END,
			exposures = flywheel_item_metrics.exposures + 1,
			updated_at = excluded.updated_at`,
		itemKind, itemID, strings.TrimSpace(title), now)
	return err
}

// AttributeFlywheelVerdict credits or penalizes items exposed in the finding's conversation/assessment/project.
func (db *DB) AttributeFlywheelVerdict(vulnerabilityID, projectID, conversationID, assessmentID, verdict string) error {
	if db == nil || strings.TrimSpace(vulnerabilityID) == "" {
		return nil
	}
	var outcome string
	switch strings.TrimSpace(verdict) {
	case "confirmed", "fixed":
		outcome = "confirmed"
	case "false_positive", "refuted":
		outcome = "false_positive"
	default:
		return nil
	}

	var clauses []string
	var args []any
	if strings.TrimSpace(conversationID) != "" {
		clauses = append(clauses, "conversation_id = ?")
		args = append(args, strings.TrimSpace(conversationID))
	}
	if strings.TrimSpace(assessmentID) != "" {
		clauses = append(clauses, "assessment_id = ?")
		args = append(args, strings.TrimSpace(assessmentID))
	}
	if len(clauses) == 0 && strings.TrimSpace(projectID) != "" {
		clauses = append(clauses, "(project_id = ? AND item_kind = 'lesson')")
		args = append(args, strings.TrimSpace(projectID))
	}
	if len(clauses) == 0 {
		return nil
	}

	rows, err := db.Query(`SELECT DISTINCT item_kind, item_id FROM flywheel_attributions
		WHERE outcome = 'exposed' AND (`+strings.Join(clauses, " OR ")+`)`, args...)
	if err != nil {
		return err
	}
	type pair struct{ kind, id string }
	var items []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.kind, &p.id); err != nil {
			rows.Close()
			return err
		}
		items = append(items, p)
	}
	rows.Close()

	now := time.Now().UTC()
	for _, it := range items {
		// Replace any prior verdict attribution for the same vulnerability + item so toggling confirmed <-> false_positive stays accurate.
		_, _ = db.Exec(`DELETE FROM flywheel_attributions WHERE item_kind=? AND item_id=? AND vulnerability_id=? AND outcome IN ('confirmed','false_positive')`,
			it.kind, it.id, vulnerabilityID)
		_, err := db.Exec(`INSERT INTO flywheel_attributions
			(item_kind, item_id, project_id, conversation_id, assessment_id, vulnerability_id, outcome, created_at, updated_at)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			it.kind, it.id, strings.TrimSpace(projectID), strings.TrimSpace(conversationID), strings.TrimSpace(assessmentID),
			strings.TrimSpace(vulnerabilityID), outcome, now, now)
		if err != nil {
			return err
		}
		if err := db.recomputeFlywheelItemMetric(it.kind, it.id, "", ""); err != nil {
			return err
		}
	}
	return nil
}

// RecordFlywheelItemFeedback records manual operator upvote/downvote or status override (e.g., deprecated / healthy).
func (db *DB) RecordFlywheelItemFeedback(itemKind, itemID, title, vote, manualOverride string) (*FlywheelItemMetric, error) {
	itemKind = strings.TrimSpace(itemKind)
	itemID = strings.TrimSpace(itemID)
	if itemKind == "" || itemID == "" {
		return nil, fmt.Errorf("item_kind 与 item_id 必填")
	}
	now := time.Now().UTC()
	if vote == "upvote" || vote == "downvote" {
		if _, err := db.Exec(`INSERT INTO flywheel_attributions (item_kind, item_id, outcome, created_at, updated_at) VALUES (?,?,?,?,?)`,
			itemKind, itemID, vote, now, now); err != nil {
			return nil, err
		}
		if itemKind == "lesson" {
			col := "helpful_hits"
			if vote == "downvote" {
				col = "misleading_hits"
			}
			_, _ = db.Exec(`UPDATE project_lessons SET `+col+` = `+col+` + 1, updated_at = CURRENT_TIMESTAMP WHERE id = ?`, itemID)
		}
	}
	if err := db.recomputeFlywheelItemMetric(itemKind, itemID, title, manualOverride); err != nil {
		return nil, err
	}
	return db.GetFlywheelItemMetric(itemKind, itemID)
}

func (db *DB) recomputeFlywheelItemMetric(itemKind, itemID, title, manualOverride string) error {
	var exposures, confirmed, fp, upvotes, downvotes int
	err := db.QueryRow(`SELECT
		COALESCE(SUM(CASE WHEN outcome='exposed' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN outcome='confirmed' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN outcome='false_positive' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN outcome='upvote' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN outcome='downvote' THEN 1 ELSE 0 END), 0)
		FROM flywheel_attributions WHERE item_kind=? AND item_id=?`, itemKind, itemID).
		Scan(&exposures, &confirmed, &fp, &upvotes, &downvotes)
	if err != nil {
		return err
	}
	var existingTitle, existingOverride string
	_ = db.QueryRow(`SELECT title, manual_override FROM flywheel_item_metrics WHERE item_kind=? AND item_id=?`, itemKind, itemID).
		Scan(&existingTitle, &existingOverride)
	if strings.TrimSpace(title) == "" {
		title = existingTitle
	}
	if manualOverride == "clear" {
		existingOverride = ""
	} else if strings.TrimSpace(manualOverride) != "" {
		existingOverride = strings.TrimSpace(manualOverride)
	}
	now := time.Now().UTC()
	score, health := ComputeFlywheelUtilityScore(confirmed, fp, upvotes, downvotes, &now, existingOverride)
	_, err = db.Exec(`INSERT INTO flywheel_item_metrics (
		item_kind, item_id, title, exposures, confirmed_outcomes, fp_outcomes, manual_upvotes, manual_downvotes,
		utility_score, health_status, manual_override, last_outcome_at, updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(item_kind, item_id) DO UPDATE SET
		title = CASE WHEN excluded.title != '' THEN excluded.title ELSE flywheel_item_metrics.title END,
		exposures = CASE WHEN excluded.exposures > flywheel_item_metrics.exposures THEN excluded.exposures ELSE flywheel_item_metrics.exposures END,
		confirmed_outcomes = excluded.confirmed_outcomes,
		fp_outcomes = excluded.fp_outcomes,
		manual_upvotes = excluded.manual_upvotes,
		manual_downvotes = excluded.manual_downvotes,
		utility_score = excluded.utility_score,
		health_status = excluded.health_status,
		manual_override = excluded.manual_override,
		last_outcome_at = excluded.last_outcome_at,
		updated_at = excluded.updated_at`,
		itemKind, itemID, title, exposures, confirmed, fp, upvotes, downvotes, score, health, existingOverride, now, now)
	return err
}

func (db *DB) GetFlywheelItemMetric(itemKind, itemID string) (*FlywheelItemMetric, error) {
	var m FlywheelItemMetric
	var lastOut sql.NullString
	var updated string
	err := db.QueryRow(`SELECT item_kind, item_id, title, exposures, confirmed_outcomes, fp_outcomes,
		manual_upvotes, manual_downvotes, utility_score, health_status, manual_override, last_outcome_at, updated_at
		FROM flywheel_item_metrics WHERE item_kind=? AND item_id=?`, strings.TrimSpace(itemKind), strings.TrimSpace(itemID)).
		Scan(&m.ItemKind, &m.ItemID, &m.Title, &m.Exposures, &m.ConfirmedOutcomes, &m.FPOutcomes,
			&m.ManualUpvotes, &m.ManualDownvotes, &m.UtilityScore, &m.HealthStatus, &m.ManualOverride, &lastOut, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m.UpdatedAt = parseDBTime(updated)
	if lastOut.Valid && strings.TrimSpace(lastOut.String) != "" {
		t := parseDBTime(lastOut.String)
		m.LastOutcomeAt = &t
	}
	return &m, nil
}

// KnowledgeUtilityScores returns utility score and health status keyed by knowledge item ID for post-rerank fusion.
func (db *DB) KnowledgeUtilityScores(ids []string) map[string]FlywheelItemMetric {
	out := make(map[string]FlywheelItemMetric, len(ids))
	if db == nil || len(ids) == 0 {
		return out
	}
	placeholders := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids)+1)
	args = append(args, "knowledge")
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	if len(placeholders) == 0 {
		return out
	}
	rows, err := db.Query(`SELECT item_kind, item_id, title, exposures, confirmed_outcomes, fp_outcomes,
		manual_upvotes, manual_downvotes, utility_score, health_status, manual_override, updated_at
		FROM flywheel_item_metrics WHERE item_kind=? AND item_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var m FlywheelItemMetric
		var updated string
		if err := rows.Scan(&m.ItemKind, &m.ItemID, &m.Title, &m.Exposures, &m.ConfirmedOutcomes, &m.FPOutcomes,
			&m.ManualUpvotes, &m.ManualDownvotes, &m.UtilityScore, &m.HealthStatus, &m.ManualOverride, &updated); err == nil {
			m.UpdatedAt = parseDBTime(updated)
			out[m.ItemID] = m
		}
	}
	return out
}

// RecordFlywheelToolOutcome stores one tool telemetry observation for a sanitized target fingerprint.
func (db *DB) RecordFlywheelToolOutcome(executionID, projectID, conversationID, assessmentID, fingerprint, toolName, outcome string, durationMS int64) error {
	if db == nil {
		return nil
	}
	fingerprint = strings.TrimSpace(fingerprint)
	toolName = strings.TrimSpace(toolName)
	if fingerprint == "" || toolName == "" {
		return nil
	}
	switch outcome {
	case FlywheelToolProductive, FlywheelToolBenignEmpty, FlywheelToolWAFBlocked, FlywheelToolTimeout, FlywheelToolExecError:
	default:
		outcome = FlywheelToolBenignEmpty
	}
	if durationMS < 0 {
		durationMS = 0
	}
	if executionID != "" {
		var existingID, existingOutcome string
		err := db.QueryRow(`SELECT id, outcome FROM flywheel_tool_outcomes WHERE execution_id=? AND tech_fingerprint=? LIMIT 1`, executionID, fingerprint).
			Scan(&existingID, &existingOutcome)
		if err == nil {
			// Allow upgrading benign_empty -> productive when a later fact or finding cites this receipt.
			if existingOutcome == FlywheelToolBenignEmpty && outcome == FlywheelToolProductive {
				_, upErr := db.Exec(`UPDATE flywheel_tool_outcomes SET outcome=? WHERE id=?`, FlywheelToolProductive, existingID)
				return upErr
			}
			return nil
		}
	}
	_, err := db.Exec(`INSERT INTO flywheel_tool_outcomes (
		id, execution_id, project_id, conversation_id, assessment_id, tech_fingerprint, tool_name, outcome, duration_ms, created_at
	) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		uuid.NewString(), strings.TrimSpace(executionID), strings.TrimSpace(projectID), strings.TrimSpace(conversationID),
		strings.TrimSpace(assessmentID), fingerprint, toolName, outcome, durationMS, time.Now().UTC())
	return err
}

// MarkExecutionProductive upgrades recorded tool telemetry for executionIDs (or deep_assessment_calls receipt IDs) cited by verified facts or findings.
func (db *DB) MarkExecutionProductive(executionIDs ...string) error {
	if db == nil || len(executionIDs) == 0 {
		return nil
	}
	for _, id := range executionIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, err := db.Exec(`UPDATE flywheel_tool_outcomes SET outcome=?
			WHERE outcome=? AND (
				execution_id=?
				OR execution_id='dac:'||?
				OR execution_id IN (SELECT execution_id FROM deep_assessment_calls WHERE id=? AND execution_id<>'')
			)`,
			FlywheelToolProductive, FlywheelToolBenignEmpty, id, id, id); err != nil {
			return err
		}
	}
	return nil
}

// ListFlywheelToolRoutingStats aggregates per-(fingerprint, tool) stats, filtered optionally by fingerprints and minCalls.
func (db *DB) ListFlywheelToolRoutingStats(fingerprints []string, minCalls int) ([]FlywheelToolRoutingStat, error) {
	if db == nil {
		return nil, nil
	}
	if minCalls < 1 {
		minCalls = 1
	}
	var where string
	var args []any
	if len(fingerprints) > 0 {
		var ph []string
		for _, fp := range fingerprints {
			fp = strings.TrimSpace(fp)
			if fp == "" {
				continue
			}
			ph = append(ph, "?")
			args = append(args, fp)
		}
		if len(ph) > 0 {
			where = " WHERE o.tech_fingerprint IN (" + strings.Join(ph, ",") + ")"
		}
	}
	args = append(args, minCalls)
	rows, err := db.Query(`SELECT
		o.tech_fingerprint,
		o.tool_name,
		COUNT(*) AS total_calls,
		SUM(CASE WHEN o.outcome='productive' THEN 1 ELSE 0 END) AS productive_calls,
		SUM(CASE WHEN o.outcome='benign_empty' THEN 1 ELSE 0 END) AS benign_empty,
		SUM(CASE WHEN o.outcome='waf_blocked' THEN 1 ELSE 0 END) AS waf_blocked_calls,
		SUM(CASE WHEN o.outcome='timeout' THEN 1 ELSE 0 END) AS timeout_calls,
		SUM(CASE WHEN o.outcome='exec_error' THEN 1 ELSE 0 END) AS exec_error_calls,
		CAST(AVG(o.duration_ms) AS INTEGER) AS avg_duration_ms,
		COALESCE(ov.disabled, 0),
		COALESCE(ov.custom_hint, '')
		FROM flywheel_tool_outcomes o
		LEFT JOIN flywheel_routing_overrides ov ON ov.tech_fingerprint = o.tech_fingerprint AND ov.tool_name = o.tool_name
		`+where+`
		GROUP BY o.tech_fingerprint, o.tool_name
		HAVING COUNT(*) >= ?
		ORDER BY o.tech_fingerprint ASC, productive_calls DESC, total_calls DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var stats []FlywheelToolRoutingStat
	for rows.Next() {
		var s FlywheelToolRoutingStat
		var disabled int
		if err := rows.Scan(&s.TechFingerprint, &s.ToolName, &s.TotalCalls, &s.ProductiveCalls, &s.BenignEmpty,
			&s.WAFBlockedCalls, &s.TimeoutCalls, &s.ExecErrorCalls, &s.AvgDurationMS, &disabled, &s.CustomHint); err != nil {
			return nil, err
		}
		s.Disabled = disabled != 0
		if s.TotalCalls > 0 {
			s.ProductiveRate = math.Round((float64(s.ProductiveCalls)/float64(s.TotalCalls))*1000) / 1000
			s.FrictionRate = math.Round((float64(s.WAFBlockedCalls+s.TimeoutCalls+s.ExecErrorCalls)/float64(s.TotalCalls))*1000) / 1000
		}
		stats = append(stats, s)
	}
	if stats == nil {
		stats = []FlywheelToolRoutingStat{}
	}
	return stats, rows.Err()
}

func (db *DB) UpsertFlywheelRoutingOverride(fingerprint, toolName string, disabled bool, customHint, userID string) error {
	fingerprint = strings.TrimSpace(fingerprint)
	toolName = strings.TrimSpace(toolName)
	if fingerprint == "" {
		return fmt.Errorf("tech_fingerprint 必填")
	}
	_, err := db.Exec(`INSERT INTO flywheel_routing_overrides (tech_fingerprint, tool_name, disabled, custom_hint, updated_by, updated_at)
		VALUES (?,?,?,?,?,?)
		ON CONFLICT(tech_fingerprint, tool_name) DO UPDATE SET
			disabled = excluded.disabled,
			custom_hint = excluded.custom_hint,
			updated_by = excluded.updated_by,
			updated_at = excluded.updated_at`,
		fingerprint, toolName, boolToInt(disabled), strings.TrimSpace(customHint), strings.TrimSpace(userID), time.Now().UTC())
	return err
}

func (db *DB) RecordFlywheelDatasetExport(kind, format string, recordCount, redactedTokens int, filterJSON, ownerUserID string) (*FlywheelDataset, error) {
	id := uuid.NewString()
	now := time.Now().UTC()
	filterJSON = normalizeJSONOrDefault(filterJSON, "{}")
	_, err := db.Exec(`INSERT INTO flywheel_datasets (id, kind, format, record_count, redacted_tokens, filter_json, owner_user_id, created_at)
		VALUES (?,?,?,?,?,?,?,?)`, id, kind, format, recordCount, redactedTokens, filterJSON, strings.TrimSpace(ownerUserID), now)
	if err != nil {
		return nil, err
	}
	return &FlywheelDataset{
		ID: id, Kind: kind, Format: format, RecordCount: recordCount,
		RedactedTokens: redactedTokens, FilterJSON: filterJSON, OwnerUserID: ownerUserID, CreatedAt: now,
	}, nil
}

func (db *DB) ListFlywheelDatasets(limit int) ([]FlywheelDataset, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := db.Query(`SELECT id, kind, format, record_count, redacted_tokens, filter_json, owner_user_id, created_at
		FROM flywheel_datasets ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FlywheelDataset{}
	for rows.Next() {
		var d FlywheelDataset
		var created string
		if err := rows.Scan(&d.ID, &d.Kind, &d.Format, &d.RecordCount, &d.RedactedTokens, &d.FilterJSON, &d.OwnerUserID, &created); err != nil {
			return nil, err
		}
		d.CreatedAt = parseDBTime(created)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (db *DB) CreateFlywheelEvalCase(c *FlywheelEvalCase) (*FlywheelEvalCase, error) {
	if c == nil || strings.TrimSpace(c.Title) == "" || strings.TrimSpace(c.PromptText) == "" {
		return nil, fmt.Errorf("评测用例标题与提示文本不能为空")
	}
	if c.ExpectedVerdict != "confirmed" && c.ExpectedVerdict != "false_positive" {
		return nil, fmt.Errorf("expected_verdict 必须是 confirmed 或 false_positive")
	}
	if strings.TrimSpace(c.ID) == "" {
		c.ID = uuid.NewString()
	}
	now := time.Now().UTC()
	c.TechTagsJSON = normalizeJSONOrDefault(c.TechTagsJSON, "[]")
	c.FixturesJSON = normalizeJSONOrDefault(c.FixturesJSON, "[]")
	c.LadderCheckpointsJSON = normalizeJSONOrDefault(c.LadderCheckpointsJSON, "{}")
	c.RedactionReportJSON = normalizeJSONOrDefault(c.RedactionReportJSON, "{}")
	_, err := db.Exec(`INSERT INTO flywheel_eval_cases (
		id, title, source_project_id, source_vulnerability_id, source_conversation_id, source_assessment_id,
		vulnerability_type, expected_verdict, tech_tags_json, prompt_text, fixtures_json, ladder_checkpoints_json, redaction_report_json,
		owner_user_id, created_at, updated_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, strings.TrimSpace(c.Title), strings.TrimSpace(c.SourceProjectID), strings.TrimSpace(c.SourceVulnerabilityID),
		strings.TrimSpace(c.SourceConversationID), strings.TrimSpace(c.SourceAssessmentID), strings.TrimSpace(c.VulnerabilityType), c.ExpectedVerdict,
		c.TechTagsJSON, strings.TrimSpace(c.PromptText), c.FixturesJSON, c.LadderCheckpointsJSON, c.RedactionReportJSON,
		strings.TrimSpace(c.OwnerUserID), now, now)
	if err != nil {
		return nil, err
	}
	return db.GetFlywheelEvalCase(c.ID)
}

func (db *DB) GetFlywheelEvalCase(id string) (*FlywheelEvalCase, error) {
	var c FlywheelEvalCase
	var created, updated string
	err := db.QueryRow(`SELECT id, title, source_project_id, source_vulnerability_id, source_conversation_id,
		COALESCE(source_assessment_id, ''),
		vulnerability_type, expected_verdict, tech_tags_json, prompt_text, fixtures_json,
		COALESCE(ladder_checkpoints_json, '{}'), redaction_report_json,
		owner_user_id, created_at, updated_at
		FROM flywheel_eval_cases WHERE id = ?`, strings.TrimSpace(id)).Scan(
		&c.ID, &c.Title, &c.SourceProjectID, &c.SourceVulnerabilityID, &c.SourceConversationID,
		&c.SourceAssessmentID,
		&c.VulnerabilityType, &c.ExpectedVerdict, &c.TechTagsJSON, &c.PromptText, &c.FixturesJSON,
		&c.LadderCheckpointsJSON, &c.RedactionReportJSON,
		&c.OwnerUserID, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFlywheelEvalCaseNotFound
	}
	if err != nil {
		return nil, err
	}
	c.CreatedAt = parseDBTime(created)
	c.UpdatedAt = parseDBTime(updated)
	return &c, nil
}

func (db *DB) ListFlywheelEvalCases(limit int) ([]FlywheelEvalCase, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := db.Query(`SELECT id, title, source_project_id, source_vulnerability_id, source_conversation_id,
		COALESCE(source_assessment_id, ''),
		vulnerability_type, expected_verdict, tech_tags_json, prompt_text, fixtures_json,
		COALESCE(ladder_checkpoints_json, '{}'), redaction_report_json,
		owner_user_id, created_at, updated_at
		FROM flywheel_eval_cases ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FlywheelEvalCase{}
	for rows.Next() {
		var c FlywheelEvalCase
		var created, updated string
		if err := rows.Scan(&c.ID, &c.Title, &c.SourceProjectID, &c.SourceVulnerabilityID, &c.SourceConversationID,
			&c.SourceAssessmentID,
			&c.VulnerabilityType, &c.ExpectedVerdict, &c.TechTagsJSON, &c.PromptText, &c.FixturesJSON,
			&c.LadderCheckpointsJSON, &c.RedactionReportJSON,
			&c.OwnerUserID, &created, &updated); err != nil {
			return nil, err
		}
		c.CreatedAt = parseDBTime(created)
		c.UpdatedAt = parseDBTime(updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (db *DB) DeleteFlywheelEvalCase(id string) error {
	res, err := db.Exec(`DELETE FROM flywheel_eval_cases WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrFlywheelEvalCaseNotFound
	}
	return nil
}

func (db *DB) CreateFlywheelEvalRun(r *FlywheelEvalRun) (*FlywheelEvalRun, error) {
	if r == nil {
		return nil, fmt.Errorf("eval run 不能为空")
	}
	if strings.TrimSpace(r.ID) == "" {
		r.ID = uuid.NewString()
	}
	if strings.TrimSpace(r.Name) == "" {
		r.Name = "离线回归评测 " + time.Now().Format("2006-01-02 15:04")
	}
	if strings.TrimSpace(r.Status) == "" {
		r.Status = "running"
	}
	r.DetailsJSON = normalizeJSONOrDefault(r.DetailsJSON, "[]")
	r.TierDistributionJSON = normalizeJSONOrDefault(r.TierDistributionJSON, "{}")
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO flywheel_eval_runs (
		id, name, ai_channel_id, model_label, flywheel_enabled, status, case_count,
		tp_count, tn_count, fp_count, fn_count, recall_rate, fp_rejection_rate,
		avg_turns, avg_tokens, avg_capability_score, tier_distribution_json, total_duration_ms,
		details_json, error_message, owner_user_id, created_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, strings.TrimSpace(r.Name), strings.TrimSpace(r.AIChannelID), strings.TrimSpace(r.ModelLabel),
		boolToInt(r.FlywheelEnabled), r.Status, r.CaseCount,
		r.TPCount, r.TNCount, r.FPCount, r.FNCount, r.RecallRate, r.FPRejectionRate,
		r.AvgTurns, r.AvgTokens, r.AvgCapabilityScore, r.TierDistributionJSON, r.TotalDurationMS,
		r.DetailsJSON, r.ErrorMessage, strings.TrimSpace(r.OwnerUserID), now)
	if err != nil {
		return nil, err
	}
	return db.GetFlywheelEvalRun(r.ID)
}

func (db *DB) CompleteFlywheelEvalRun(r *FlywheelEvalRun) error {
	if r == nil || strings.TrimSpace(r.ID) == "" {
		return ErrFlywheelEvalRunNotFound
	}
	now := time.Now().UTC()
	r.DetailsJSON = normalizeJSONOrDefault(r.DetailsJSON, "[]")
	r.TierDistributionJSON = normalizeJSONOrDefault(r.TierDistributionJSON, "{}")
	_, err := db.Exec(`UPDATE flywheel_eval_runs SET
		model_label=?, status=?, case_count=?, tp_count=?, tn_count=?, fp_count=?, fn_count=?,
		recall_rate=?, fp_rejection_rate=?, avg_turns=?, avg_tokens=?,
		avg_capability_score=?, tier_distribution_json=?, total_duration_ms=?,
		details_json=?, error_message=?, completed_at=?
		WHERE id=?`,
		strings.TrimSpace(r.ModelLabel), r.Status, r.CaseCount, r.TPCount, r.TNCount, r.FPCount, r.FNCount,
		r.RecallRate, r.FPRejectionRate, r.AvgTurns, r.AvgTokens,
		r.AvgCapabilityScore, r.TierDistributionJSON, r.TotalDurationMS,
		r.DetailsJSON, r.ErrorMessage, now, strings.TrimSpace(r.ID))
	return err
}

func (db *DB) GetFlywheelEvalRun(id string) (*FlywheelEvalRun, error) {
	var r FlywheelEvalRun
	var fw int
	var created string
	var completed sql.NullString
	err := db.QueryRow(`SELECT id, name, ai_channel_id, model_label, flywheel_enabled, status, case_count,
		tp_count, tn_count, fp_count, fn_count, recall_rate, fp_rejection_rate,
		avg_turns, avg_tokens, COALESCE(avg_capability_score, 0), COALESCE(tier_distribution_json, '{}'),
		total_duration_ms, details_json, error_message, owner_user_id, created_at, completed_at
		FROM flywheel_eval_runs WHERE id = ?`, strings.TrimSpace(id)).Scan(
		&r.ID, &r.Name, &r.AIChannelID, &r.ModelLabel, &fw, &r.Status, &r.CaseCount,
		&r.TPCount, &r.TNCount, &r.FPCount, &r.FNCount, &r.RecallRate, &r.FPRejectionRate,
		&r.AvgTurns, &r.AvgTokens, &r.AvgCapabilityScore, &r.TierDistributionJSON,
		&r.TotalDurationMS, &r.DetailsJSON, &r.ErrorMessage, &r.OwnerUserID, &created, &completed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFlywheelEvalRunNotFound
	}
	if err != nil {
		return nil, err
	}
	r.FlywheelEnabled = fw != 0
	r.CreatedAt = parseDBTime(created)
	if completed.Valid && strings.TrimSpace(completed.String) != "" {
		t := parseDBTime(completed.String)
		r.CompletedAt = &t
	}
	return &r, nil
}

func (db *DB) ListFlywheelEvalRuns(limit int) ([]FlywheelEvalRun, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := db.Query(`SELECT id, name, ai_channel_id, model_label, flywheel_enabled, status, case_count,
		tp_count, tn_count, fp_count, fn_count, recall_rate, fp_rejection_rate,
		avg_turns, avg_tokens, COALESCE(avg_capability_score, 0), COALESCE(tier_distribution_json, '{}'),
		total_duration_ms, details_json, error_message, owner_user_id, created_at, completed_at
		FROM flywheel_eval_runs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FlywheelEvalRun{}
	for rows.Next() {
		var r FlywheelEvalRun
		var fw int
		var created string
		var completed sql.NullString
		if err := rows.Scan(&r.ID, &r.Name, &r.AIChannelID, &r.ModelLabel, &fw, &r.Status, &r.CaseCount,
			&r.TPCount, &r.TNCount, &r.FPCount, &r.FNCount, &r.RecallRate, &r.FPRejectionRate,
			&r.AvgTurns, &r.AvgTokens, &r.AvgCapabilityScore, &r.TierDistributionJSON,
			&r.TotalDurationMS, &r.DetailsJSON, &r.ErrorMessage, &r.OwnerUserID, &created, &completed); err != nil {
			return nil, err
		}
		r.FlywheelEnabled = fw != 0
		r.CreatedAt = parseDBTime(created)
		if completed.Valid && strings.TrimSpace(completed.String) != "" {
			t := parseDBTime(completed.String)
			r.CompletedAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetFlywheelOverviewStats aggregates flywheel health, precision trend, top contributors, and low-utility warnings.
func (db *DB) GetFlywheelOverviewStats() (*FlywheelOverviewStats, error) {
	st := &FlywheelOverviewStats{
		TopItems:    []FlywheelItemMetric{},
		ReviewItems: []FlywheelItemMetric{},
		Trends:      []FlywheelTrendPoint{},
	}
	if db == nil {
		return st, nil
	}
	_ = db.QueryRow(`SELECT
		COALESCE(SUM(CASE WHEN status='draft' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status='published' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status='rejected' THEN 1 ELSE 0 END), 0)
		FROM flywheel_candidates`).Scan(&st.DraftCandidates, &st.PublishedCandidates, &st.RejectedCandidates)

	_ = db.QueryRow(`SELECT
		COALESCE(SUM(CASE WHEN health_status='boosted' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN health_status IN ('needs_review','deprecated') THEN 1 ELSE 0 END), 0)
		FROM flywheel_item_metrics`).Scan(&st.BoostedItems, &st.NeedsReviewItems)

	_ = db.QueryRow(`SELECT COUNT(DISTINCT tech_fingerprint), COUNT(*) FROM flywheel_tool_outcomes`).
		Scan(&st.ActiveFingerprints, &st.TrackedToolOutcomes)
	_ = db.QueryRow(`SELECT COUNT(*) FROM flywheel_eval_cases`).Scan(&st.EvalCaseCount)
	_ = db.QueryRow(`SELECT COUNT(*) FROM flywheel_eval_runs`).Scan(&st.EvalRunCount)
	_ = db.QueryRow(`SELECT COUNT(*) FROM flywheel_datasets`).Scan(&st.DatasetExportCount)
	if _, doneAt, ok, err := db.GetFlywheelSyncState("initial_backfill_v1"); err == nil && ok {
		st.InitialBackfillCompleted = true
		st.LastBackfillAt = doneAt
	}

	_ = db.QueryRow(`SELECT
		COALESCE(SUM(CASE WHEN status IN ('confirmed','fixed') THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN status='false_positive' THEN 1 ELSE 0 END), 0)
		FROM vulnerabilities WHERE manually_archived = 0`).Scan(&st.ConfirmedFindings, &st.FalsePosFindings)
	if denom := st.ConfirmedFindings + st.FalsePosFindings; denom > 0 {
		st.OverallPrecisionRate = math.Round((float64(st.ConfirmedFindings)/float64(denom))*1000) / 1000
	}

	if rows, err := db.Query(`SELECT item_kind, item_id, title, exposures, confirmed_outcomes, fp_outcomes,
		manual_upvotes, manual_downvotes, utility_score, health_status, manual_override, updated_at
		FROM flywheel_item_metrics WHERE health_status != 'deprecated'
		ORDER BY utility_score DESC, confirmed_outcomes DESC, exposures DESC LIMIT 8`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var m FlywheelItemMetric
			var updated string
			if rows.Scan(&m.ItemKind, &m.ItemID, &m.Title, &m.Exposures, &m.ConfirmedOutcomes, &m.FPOutcomes,
				&m.ManualUpvotes, &m.ManualDownvotes, &m.UtilityScore, &m.HealthStatus, &m.ManualOverride, &updated) == nil {
				m.UpdatedAt = parseDBTime(updated)
				st.TopItems = append(st.TopItems, m)
			}
		}
	}

	if rows, err := db.Query(`SELECT item_kind, item_id, title, exposures, confirmed_outcomes, fp_outcomes,
		manual_upvotes, manual_downvotes, utility_score, health_status, manual_override, updated_at
		FROM flywheel_item_metrics WHERE health_status IN ('needs_review','deprecated')
		ORDER BY fp_outcomes DESC, utility_score ASC LIMIT 8`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var m FlywheelItemMetric
			var updated string
			if rows.Scan(&m.ItemKind, &m.ItemID, &m.Title, &m.Exposures, &m.ConfirmedOutcomes, &m.FPOutcomes,
				&m.ManualUpvotes, &m.ManualDownvotes, &m.UtilityScore, &m.HealthStatus, &m.ManualOverride, &updated) == nil {
				m.UpdatedAt = parseDBTime(updated)
				st.ReviewItems = append(st.ReviewItems, m)
			}
		}
	}

	// Build weekly precision and token efficiency trend over recent 8 weeks of adjudicated vulnerabilities.
	if rows, err := db.Query(`SELECT
		strftime('%Y-W%W', v.updated_at) AS wk,
		SUM(CASE WHEN v.status IN ('confirmed','fixed') THEN 1 ELSE 0 END) AS conf,
		SUM(CASE WHEN v.status='false_positive' THEN 1 ELSE 0 END) AS fp,
		COALESCE((
			SELECT SUM(u.total_tokens) FROM model_token_usage u
			WHERE u.conversation_id IN (
				SELECT DISTINCT v2.conversation_id FROM vulnerabilities v2
				WHERE v2.manually_archived = 0
				  AND v2.status IN ('confirmed','fixed')
				  AND COALESCE(v2.conversation_id, '') != ''
				  AND strftime('%Y-W%W', v2.updated_at) = strftime('%Y-W%W', v.updated_at)
			)
		), 0) AS tok
		FROM vulnerabilities v
		WHERE v.manually_archived = 0 AND v.status IN ('confirmed','fixed','false_positive') AND strftime('%Y-W%W', v.updated_at) IS NOT NULL
		GROUP BY wk ORDER BY wk DESC LIMIT 8`); err == nil {
		defer rows.Close()
		var rev []FlywheelTrendPoint
		for rows.Next() {
			var p FlywheelTrendPoint
			var totalTok int64
			if rows.Scan(&p.Period, &p.ConfirmedCount, &p.FalsePosCount, &totalTok) == nil {
				if d := p.ConfirmedCount + p.FalsePosCount; d > 0 {
					p.PrecisionRate = math.Round((float64(p.ConfirmedCount)/float64(d))*1000) / 1000
				}
				if p.ConfirmedCount > 0 && totalTok > 0 {
					p.AvgTokensPerFind = math.Round(float64(totalTok) / float64(p.ConfirmedCount))
				}
				rev = append(rev, p)
			}
		}
		for i := len(rev) - 1; i >= 0; i-- {
			st.Trends = append(st.Trends, rev[i])
		}
	}

	return st, nil
}

// ToolRoutingGuidelines returns concise empirical warnings/custom hints keyed by tool_name for Pi Tool.PromptGuidelines.
func (db *DB) ToolRoutingGuidelines(minCalls int) map[string]string {
	if db == nil {
		return nil
	}
	stats, err := db.ListFlywheelToolRoutingStats(nil, minCalls)
	if err != nil || len(stats) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, st := range stats {
		if st.Disabled || out[st.ToolName] != "" {
			continue
		}
		switch {
		case st.CustomHint != "":
			out[st.ToolName] = fmt.Sprintf("[Flywheel %s] %s", st.TechFingerprint, st.CustomHint)
		case st.WAFBlockedCalls >= 2 && float64(st.WAFBlockedCalls)/float64(st.TotalCalls) >= 0.45:
			out[st.ToolName] = fmt.Sprintf("[Flywheel %s] High historical WAF block rate (%.0f%%); lower rate or prefer passive checks.",
				st.TechFingerprint, float64(st.WAFBlockedCalls)*100/float64(st.TotalCalls))
		case st.TimeoutCalls >= 2 && float64(st.TimeoutCalls)/float64(st.TotalCalls) >= 0.45:
			out[st.ToolName] = fmt.Sprintf("[Flywheel %s] High historical timeout rate (%.0f%%); narrow target scope.",
				st.TechFingerprint, float64(st.TimeoutCalls)*100/float64(st.TotalCalls))
		}
	}
	return out
}

// GetFlywheelSyncState reads a persisted flywheel sync/backfill checkpoint by key.
func (db *DB) GetFlywheelSyncState(syncKey string) (string, *time.Time, bool, error) {
	if db == nil || strings.TrimSpace(syncKey) == "" {
		return "", nil, false, nil
	}
	var summary, completedRaw string
	err := db.QueryRow(`SELECT summary_json, completed_at FROM flywheel_sync_state WHERE sync_key = ?`, strings.TrimSpace(syncKey)).
		Scan(&summary, &completedRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, nil
	}
	if err != nil {
		return "", nil, false, err
	}
	t := parseDBTime(completedRaw)
	return summary, &t, true, nil
}

// SaveFlywheelSyncState records or updates a persisted flywheel sync/backfill checkpoint.
func (db *DB) SaveFlywheelSyncState(syncKey, summaryJSON string) error {
	if db == nil || strings.TrimSpace(syncKey) == "" {
		return nil
	}
	now := time.Now().UTC()
	_, err := db.Exec(`INSERT INTO flywheel_sync_state (sync_key, summary_json, completed_at)
		VALUES (?, ?, ?)
		ON CONFLICT(sync_key) DO UPDATE SET
			summary_json = excluded.summary_json,
			completed_at = excluded.completed_at`,
		strings.TrimSpace(syncKey), normalizeJSONOrDefault(summaryJSON, "{}"), now)
	return err
}
