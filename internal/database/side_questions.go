package database

import (
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var ErrSideQuestionBusy = errors.New("当前会话已有正在执行的旁路提问，请等待完成或先停止")
var ErrSideQuestionIdempotencyConflict = errors.New("client_request_id 已绑定不同的旁路问题")

type SideQuestionSession struct {
	ScopeKey        string    `json:"scope_key"`
	ParentKind      string    `json:"parent_kind"`
	ConversationID  string    `json:"conversation_id,omitempty"`
	AssessmentID    string    `json:"assessment_id,omitempty"`
	StepID          string    `json:"step_id,omitempty"`
	OwnerUserID     string    `json:"owner_user_id,omitempty"`
	SnapshotVersion int       `json:"snapshot_version"`
	ClearGeneration int       `json:"clear_generation"`
	UpdatedAt       time.Time `json:"updated_at"`
}

type SideQuestionRequest struct {
	ID              string     `json:"id"`
	ScopeKey        string     `json:"scope_key"`
	ClientRequestID string     `json:"client_request_id,omitempty"`
	OwnerUserID     string     `json:"owner_user_id,omitempty"`
	Question        string     `json:"question"`
	Answer          string     `json:"answer"`
	Status          string     `json:"status"` // running | completed | cancelled | failed | interrupted
	ErrorMessage    string     `json:"error_message,omitempty"`
	ModelLabel      string     `json:"model_label,omitempty"`
	TotalTokens     int        `json:"total_tokens,omitempty"`
	Ordinal         int        `json:"ordinal"`
	CreatedAt       time.Time  `json:"created_at"`
	CompletedAt     *time.Time `json:"completed_at,omitempty"`
}

// RecoverInterruptedSideQuestions marks leftover in-flight side questions from a previous
// server process as `interrupted` without replaying them automatically.
func (db *DB) RecoverInterruptedSideQuestions() error {
	if db == nil {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := db.Exec(`
		UPDATE side_question_requests
		SET status = 'interrupted', completed_at = COALESCE(completed_at, ?)
		WHERE status = 'running'
	`, now)
	return err
}

func (db *DB) EnsureSideQuestionSession(scopeKey, parentKind, convID, assessmentID, stepID, ownerUserID string) (SideQuestionSession, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := db.Exec(`
		INSERT INTO side_question_sessions (
			scope_key, parent_kind, conversation_id, assessment_id, step_id, owner_user_id, snapshot_version, clear_generation, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 1, 0, ?)
		ON CONFLICT(scope_key) DO UPDATE SET
			snapshot_version = side_question_sessions.snapshot_version + 1,
			updated_at = excluded.updated_at
	`, scopeKey, parentKind, convID, assessmentID, stepID, ownerUserID, now)
	if err != nil {
		return SideQuestionSession{}, err
	}
	return db.GetSideQuestionSession(scopeKey)
}

func (db *DB) GetSideQuestionSession(scopeKey string) (SideQuestionSession, error) {
	var s SideQuestionSession
	var updatedRaw string
	err := db.QueryRow(`
		SELECT scope_key, parent_kind, conversation_id, assessment_id, step_id, owner_user_id, snapshot_version, clear_generation, updated_at
		FROM side_question_sessions WHERE scope_key = ?
	`, scopeKey).Scan(&s.ScopeKey, &s.ParentKind, &s.ConversationID, &s.AssessmentID, &s.StepID, &s.OwnerUserID, &s.SnapshotVersion, &s.ClearGeneration, &updatedRaw)
	if err != nil {
		return s, err
	}
	s.UpdatedAt = parseDBTime(updatedRaw)
	return s, nil
}

func scanSideQuestionRequest(row interface{ Scan(...any) error }) (*SideQuestionRequest, error) {
	var r SideQuestionRequest
	var createdRaw string
	var completedRaw sql.NullString
	err := row.Scan(
		&r.ID, &r.ScopeKey, &r.ClientRequestID, &r.OwnerUserID,
		&r.Question, &r.Answer, &r.Status, &r.ErrorMessage,
		&r.ModelLabel, &r.TotalTokens, &r.Ordinal, &createdRaw, &completedRaw,
	)
	if err != nil {
		return nil, err
	}
	r.CreatedAt = parseDBTime(createdRaw)
	if completedRaw.Valid && strings.TrimSpace(completedRaw.String) != "" {
		tm := parseDBTime(completedRaw.String)
		r.CompletedAt = &tm
	}
	return &r, nil
}

const sideQuestionReqCols = `id, scope_key, client_request_id, owner_user_id, question, answer, status, error_message, model_label, total_tokens, ordinal, created_at, completed_at`

// CreateSideQuestionRequest atomically checks idempotency (`client_request_id`), verifies
// no other request is `running` for `scopeKey`, and inserts a new `running` side-question row.
func (db *DB) CreateSideQuestionRequest(scopeKey, clientReqID, ownerUserID, question, modelLabel string) (*SideQuestionRequest, int, bool, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, 0, false, err
	}
	defer tx.Rollback()

	var clearGen int
	if err := tx.QueryRow(`SELECT clear_generation FROM side_question_sessions WHERE scope_key = ?`, scopeKey).Scan(&clearGen); err != nil {
		return nil, 0, false, err
	}

	clientReqID = strings.TrimSpace(clientReqID)
	if clientReqID != "" {
		existing, sErr := scanSideQuestionRequest(tx.QueryRow(`SELECT `+sideQuestionReqCols+` FROM side_question_requests WHERE scope_key = ? AND client_request_id = ? LIMIT 1`, scopeKey, clientReqID))
		if sErr == nil && existing != nil {
			if existing.Question != question {
				return nil, clearGen, false, ErrSideQuestionIdempotencyConflict
			}
			_ = tx.Commit()
			return existing, clearGen, true, nil
		}
	}

	var activeCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM side_question_requests WHERE scope_key = ? AND status = 'running'`, scopeKey).Scan(&activeCount); err != nil {
		return nil, clearGen, false, err
	}
	if activeCount > 0 {
		return nil, clearGen, false, ErrSideQuestionBusy
	}

	var maxOrd sql.NullInt64
	_ = tx.QueryRow(`SELECT MAX(ordinal) FROM side_question_requests WHERE scope_key = ?`, scopeKey).Scan(&maxOrd)
	ordinal := int(maxOrd.Int64) + 1

	id := uuid.NewString()
	now := time.Now().UTC()
	_, err = tx.Exec(`
		INSERT INTO side_question_requests (
			id, scope_key, client_request_id, owner_user_id, question, answer, status, error_message, model_label, total_tokens, ordinal, created_at
		) VALUES (?, ?, ?, ?, ?, '', 'running', '', ?, 0, ?, ?)
	`, id, scopeKey, clientReqID, ownerUserID, question, modelLabel, ordinal, now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, clearGen, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, clearGen, false, err
	}
	return &SideQuestionRequest{
		ID:              id,
		ScopeKey:        scopeKey,
		ClientRequestID: clientReqID,
		OwnerUserID:     ownerUserID,
		Question:        question,
		Status:          "running",
		ModelLabel:      modelLabel,
		Ordinal:         ordinal,
		CreatedAt:       now,
	}, clearGen, false, nil
}

// FinalizeSideQuestionRequest writes the terminal answer/status ONLY if clear_generation has not advanced.
func (db *DB) FinalizeSideQuestionRequest(id, scopeKey string, expectedClearGen int, answer, status, errMsg, modelLabel string, totalTokens int) (*SideQuestionRequest, bool, error) {
	tx, err := db.Begin()
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()

	var curGen int
	if err := tx.QueryRow(`SELECT clear_generation FROM side_question_sessions WHERE scope_key = ?`, scopeKey).Scan(&curGen); err != nil {
		return nil, false, err
	}
	if curGen != expectedClearGen {
		return nil, false, nil
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := tx.Exec(`
		UPDATE side_question_requests
		SET answer = ?, status = ?, error_message = ?, model_label = CASE WHEN ? <> '' THEN ? ELSE model_label END, total_tokens = ?, completed_at = ?
		WHERE id = ? AND scope_key = ?
	`, answer, status, errMsg, modelLabel, modelLabel, totalTokens, now, id, scopeKey)
	if err != nil {
		return nil, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, false, nil
	}
	updated, err := scanSideQuestionRequest(tx.QueryRow(`SELECT `+sideQuestionReqCols+` FROM side_question_requests WHERE id = ?`, id))
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return updated, true, nil
}

func (db *DB) GetSideQuestionRequest(id string) (*SideQuestionRequest, error) {
	return scanSideQuestionRequest(db.QueryRow(`SELECT `+sideQuestionReqCols+` FROM side_question_requests WHERE id = ?`, strings.TrimSpace(id)))
}

func (db *DB) ListSideQuestionRequests(scopeKey string, beforeOrdinal, limit int) (items []SideQuestionRequest, current *SideQuestionRequest, nextCursor int, err error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	query := `SELECT ` + sideQuestionReqCols + ` FROM side_question_requests WHERE scope_key = ?`
	args := []any{scopeKey}
	if beforeOrdinal > 0 {
		query += ` AND ordinal < ?`
		args = append(args, beforeOrdinal)
	}
	query += ` ORDER BY ordinal DESC LIMIT ?`
	args = append(args, limit+1)

	rows, qErr := db.Query(query, args...)
	if qErr != nil {
		return nil, nil, 0, qErr
	}
	defer rows.Close()

	items = []SideQuestionRequest{}
	for rows.Next() {
		item, sErr := scanSideQuestionRequest(rows)
		if sErr != nil {
			return nil, nil, 0, sErr
		}
		items = append(items, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, 0, err
	}
	if len(items) > limit {
		items = items[:limit]
		nextCursor = items[len(items)-1].Ordinal
	}

	if cur, cErr := scanSideQuestionRequest(db.QueryRow(`SELECT `+sideQuestionReqCols+` FROM side_question_requests WHERE scope_key = ? AND status = 'running' ORDER BY ordinal DESC LIMIT 1`, scopeKey)); cErr == nil {
		current = cur
	}
	return items, current, nextCursor, nil
}

// ClearSideQuestions increments clear_generation and deletes all side-question rows for scopeKey,
// leaving the parent conversation or deep assessment completely untouched.
func (db *DB) ClearSideQuestions(scopeKey string) (int, error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = tx.Exec(`
		UPDATE side_question_sessions
		SET clear_generation = clear_generation + 1, updated_at = ?
		WHERE scope_key = ?
	`, now, scopeKey)

	res, err := tx.Exec(`DELETE FROM side_question_requests WHERE scope_key = ?`, scopeKey)
	if err != nil {
		return 0, err
	}
	deleted, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int(deleted), nil
}
