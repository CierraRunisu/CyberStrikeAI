package workflow

import (
	"strconv"
)

// WorkflowNodeOutput is the per-node lambda payload (alias for Agent edge type alignment).
type WorkflowNodeOutput = map[string]interface{}

func cacheKey(workflowID string, version int) string {
	return workflowID + ":" + strconv.Itoa(version)
}
