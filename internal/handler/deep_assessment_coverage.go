package handler

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

func (h *AgentHandler) DeepAssessmentCoverage(c *gin.Context) {
	store := h.deepAssessments.Store
	id := c.Param("id")
	task, err := store.Get(id)
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	ledger, err := store.Coverage(id)
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	c.JSON(http.StatusOK, ledger)
	_ = task
}

func (h *AgentHandler) DeepAssessmentLedger(c *gin.Context) {
	store := h.deepAssessments.Store
	id := c.Param("id")
	task, err := store.Get(id)
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	hyps, err := store.ListHypotheses(id, "", 0, 100)
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	caps, err := store.ListCapabilities(id, "", 0, 100)
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	disc, err := store.ListDiscoveryArtifacts(id)
	if err != nil {
		deepAssessmentError(c, err)
		return
	}
	policy := task.CapabilityPolicy
	if policy == "" {
		policy = "shadow"
	}
	c.JSON(http.StatusOK, gin.H{
		"capability_policy":   policy,
		"hypotheses":          hyps,
		"capabilities":        caps,
		"discovery_artifacts": disc,
	})
}
