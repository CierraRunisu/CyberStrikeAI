package database

import (
	"context"
	"database/sql"
	"iter"
)

// ConversationExportWriter consumes one message at a time. The detail iterator
// belongs to the current read transaction and must be consumed in WriteMessage.
type ConversationExportWriter interface {
	BeginConversation(*Conversation, int) error
	WriteMessage(Message, iter.Seq2[ProcessDetail, error]) error
	EndConversation() error
}

// ExportConversation reads a single snapshot, without the history view's
// deduplication, summarization, or best-effort handling of missing details.
func (db *DB) ExportConversation(ctx context.Context, id string, out ConversationExportWriter) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	conv, err := scanConversationHeader(tx.QueryRowContext(ctx, conversationHeaderSQL, id))
	if err != nil {
		return err
	}
	conv.Retest, err = scanVulnerabilityRetest(id, tx.QueryRowContext(ctx, vulnerabilityRetestSQL, id))
	if err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM messages WHERE conversation_id = ?", id).Scan(&count); err != nil {
		return err
	}
	if err := out.BeginConversation(conv, count); err != nil {
		return err
	}

	// Use the (message_id, created_at) index. A join here would read the full
	// message and reasoning again for every event in a long reply.
	details, err := tx.PrepareContext(ctx, `SELECT id, event_type, COALESCE(message, ''), COALESCE(data, ''), created_at
		FROM process_details WHERE message_id = ? AND conversation_id = ? ORDER BY created_at, rowid`)
	if err != nil {
		return err
	}
	defer details.Close()
	rows, err := tx.QueryContext(ctx, conversationMessagesSQL, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		m, err := scanConversationMessage(rows, nil)
		if err != nil {
			return err
		}
		if err := out.WriteMessage(m, exportDetails(ctx, details, m.ID, id)); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return out.EndConversation()
}

func exportDetails(ctx context.Context, stmt *sql.Stmt, messageID, conversationID string) iter.Seq2[ProcessDetail, error] {
	return func(yield func(ProcessDetail, error) bool) {
		rows, err := stmt.QueryContext(ctx, messageID, conversationID)
		if err != nil {
			yield(ProcessDetail{}, err)
			return
		}
		defer rows.Close()
		for rows.Next() {
			d := ProcessDetail{MessageID: messageID, ConversationID: conversationID}
			var createdAt string
			if err := rows.Scan(&d.ID, &d.EventType, &d.Message, &d.Data, &createdAt); err != nil {
				yield(ProcessDetail{}, err)
				return
			}
			d.CreatedAt = parseDBTime(createdAt)
			if !yield(d, nil) {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(ProcessDetail{}, err)
		}
	}
}
