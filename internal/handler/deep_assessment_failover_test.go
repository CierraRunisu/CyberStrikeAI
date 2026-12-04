package handler

import (
	"errors"
	"testing"
)

func TestIsModelRefusalOrQuotaError(t *testing.T) {
	positives := []string{
		`provider error: {"finish_reason":"content_filter"}`,
		`I'm sorry, but I can't assist with penetration testing`,
		`抱歉，我无法协助执行该请求`,
		`OpenCode GoUsageLimitError: usage_limit_reached`,
		`429 insufficient_quota: billing_hard_limit reached`,
	}
	for _, msg := range positives {
		if !IsModelRefusalOrQuotaError(errors.New(msg)) {
			t.Errorf("expected refusal/quota match for: %s", msg)
		}
	}
	negatives := []string{
		`connection reset by peer`,
		`invalid JSON syntax in tool arguments`,
		`401 invalid api key`,
	}
	for _, msg := range negatives {
		if IsModelRefusalOrQuotaError(errors.New(msg)) {
			t.Errorf("unexpected refusal/quota match for: %s", msg)
		}
	}
}
