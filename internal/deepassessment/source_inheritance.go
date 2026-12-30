package deepassessment

import "strings"

// SourceAssessmentSummary presents a compact read-only snapshot of a linked
// prior deep assessment so Planner and Workers can reuse verified facts, settled
// intents, and cold digests without re-running baseline reconnaissance.
type SourceAssessmentSummary struct {
	ID             string           `json:"id"`
	Name           string           `json:"name"`
	Status         string           `json:"status"`
	Summary        string           `json:"summary,omitempty"`
	RecentFacts    []Fact           `json:"recent_facts,omitempty"`
	SettledIntents []map[string]any `json:"settled_intents,omitempty"`
	ColdDigests    []map[string]any `json:"cold_digests,omitempty"`
	FindingNodes   []map[string]any `json:"findings,omitempty"`
}

// SourceAssessmentsOverview builds bounded read-only overviews for authorized linked source assessments.
func (s *Store) SourceAssessmentsOverview(
	selfID string,
	sourceIDs []string,
	canReadTask func(taskID string) bool,
	allowNode func(Node) bool,
) []SourceAssessmentSummary {
	cleaned := NormalizeSourceAssessmentIDs(selfID, sourceIDs)
	if len(cleaned) == 0 {
		return nil
	}
	out := make([]SourceAssessmentSummary, 0, len(cleaned))
	for _, srcID := range cleaned {
		if canReadTask != nil && !canReadTask(srcID) {
			continue
		}
		srcTask, err := s.Get(srcID)
		if err != nil || srcTask == nil {
			continue
		}
		item := SourceAssessmentSummary{
			ID:      srcTask.ID,
			Name:    Clip(srcTask.Name, 160),
			Status:  srcTask.Status,
			Summary: Clip(srcTask.Summary, 500),
		}
		if facts, fErr := s.FactsLimit(srcTask.ID, "", 12); fErr == nil {
			for i := range facts {
				facts[i].Body = ""
				facts[i].Summary = Clip(facts[i].Summary, 240)
			}
			item.RecentFacts = facts
		}
		for _, st := range srcTask.Steps {
			if st.Status != "completed" && st.Status != "blocked" {
				continue
			}
			if len(item.SettledIntents) >= 10 {
				break
			}
			entry := map[string]any{
				"id":      st.ID,
				"title":   Clip(st.Title, 140),
				"status":  st.Status,
				"summary": Clip(st.Summary, 240),
			}
			if st.ExhaustedReason != "" {
				entry["exhausted_reason"] = st.ExhaustedReason
			}
			item.SettledIntents = append(item.SettledIntents, entry)
		}
		if graph, gErr := s.GraphVisible(srcTask.ID, "", 40, 0, allowNode); gErr == nil {
			for _, n := range graph.Nodes {
				switch n.Kind {
				case "digest":
					if len(item.ColdDigests) < 8 {
						item.ColdDigests = append(item.ColdDigests, map[string]any{
							"id":           n.ID,
							"title":        Clip(n.Title, 180),
							"detail_count": n.DetailCount,
						})
					}
				case "finding":
					if len(item.FindingNodes) < 12 && (allowNode == nil || allowNode(n)) {
						item.FindingNodes = append(item.FindingNodes, map[string]any{
							"id":    n.ID,
							"title": Clip(n.Title, 180),
							"state": n.State,
						})
					}
				}
			}
		}
		out = append(out, item)
	}
	return out
}

// HasLinkedSourceAssessment checks whether candidateID is explicitly linked in task.SourceAssessmentIDs.
func (t *Task) HasLinkedSourceAssessment(candidateID string) bool {
	if t == nil {
		return false
	}
	cand := strings.TrimSpace(candidateID)
	if cand == "" || cand == t.ID {
		return false
	}
	for _, id := range t.SourceAssessmentIDs {
		if strings.TrimSpace(id) == cand {
			return true
		}
	}
	return false
}
