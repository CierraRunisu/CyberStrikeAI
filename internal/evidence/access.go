package evidence

// Visibility is constructed from authenticated server permissions, never from
// query parameters. Apply it before LIMIT so pagination cannot reveal counts or
// skip a user's records merely because other users have more recent activity.
type Visibility struct {
	UserID           string
	AllHTTP          bool
	LLM              bool
	OwnConversations bool
	ProjectRead      bool
	AllProjects      bool
	OwnProjects      bool
}

func visibilitySQL(v *Visibility) (string, []any) {
	if v == nil {
		return "", nil
	}
	sql := ` AND ((kind='llm' AND ?) OR (kind='http' AND (? OR
 (conversation_id<>'' AND EXISTS(SELECT 1 FROM conversations c WHERE c.id=e.conversation_id AND (
  (? AND c.owner_user_id=?) OR EXISTS(SELECT 1 FROM rbac_resource_assignments a WHERE a.user_id=? AND a.resource_type='conversation' AND a.resource_id=c.id) OR
  EXISTS(SELECT 1 FROM projects p WHERE p.id=c.project_id AND ((? AND p.owner_user_id=?) OR EXISTS(SELECT 1 FROM rbac_resource_assignments a WHERE a.user_id=? AND a.resource_type='project' AND a.resource_id=p.id)))
 ))) OR
 (conversation_id='' AND project_id<>'' AND ? AND (? OR EXISTS(SELECT 1 FROM projects p WHERE p.id=e.project_id AND ((? AND p.owner_user_id=?) OR EXISTS(SELECT 1 FROM rbac_resource_assignments a WHERE a.user_id=? AND a.resource_type='project' AND a.resource_id=p.id))))) OR
 (conversation_id='' AND project_id='' AND owner_id=?)
 )))`
	return sql, []any{v.LLM, v.AllHTTP, v.OwnConversations, v.UserID, v.UserID, v.OwnConversations, v.UserID, v.UserID, v.ProjectRead, v.AllProjects, v.OwnProjects, v.UserID, v.UserID, v.UserID}
}
