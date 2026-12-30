package multiagent

import (
	"context"
	"fmt"
	"strings"

	"cyberstrike-ai/internal/agents"
	"cyberstrike-ai/internal/config"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/modeltier"
	"cyberstrike-ai/internal/project"
	"cyberstrike-ai/internal/reasoning"
)

type agentProfileKey struct{}
type modelProfileKey struct{}
type explicitAIChannelKey struct{}

// WithExplicitAIChannel 记录本次运行是否由调用方显式指定了单一 AI 通道（非「跟随默认通道」）。
func WithExplicitAIChannel(ctx context.Context, channelID string) context.Context {
	return context.WithValue(ctx, explicitAIChannelKey{}, strings.TrimSpace(channelID))
}

// ExplicitAIChannel 返回调用方显式指定的 AI 通道 ID；跟随默认通道时返回空字符串。
func ExplicitAIChannel(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(explicitAIChannelKey{}).(string)
	return strings.TrimSpace(v)
}

// WithModelProfile 为本次运行显式指定模型认知分层策略（inherit | eco | max | test）。
func WithModelProfile(ctx context.Context, modelProfile string) context.Context {
	return context.WithValue(ctx, modelProfileKey{}, strings.TrimSpace(modelProfile))
}

func modelProfileOverride(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	v, ok := ctx.Value(modelProfileKey{}).(string)
	return v, ok
}

// ResolveEffectiveModelProfile 按优先级解析模型认知分层档位：
// 运行上下文显式指定 > 对话保存的选择 > 剧本默认策略 > 项目 scope_json.default_model_profile > inherit。
func ResolveEffectiveModelProfile(ctx context.Context, db *database.DB, conversationID, projectID string, profile *agents.OrchestratorMarkdown) string {
	return ResolveEffectiveModelProfileWithReasoning(ctx, db, conversationID, projectID, profile, nil, false)
}

// ResolveEffectiveModelProfileWithReasoning 按优先级解析模型认知分层档位：
// 运行上下文显式指定 > 本轮思考强度自动映射（未手动锁定具体 AI 通道且通道允许客户端推理覆盖时） > 对话保存的选择 > 剧本默认策略 > 项目 scope_json.default_model_profile > inherit。
func ResolveEffectiveModelProfileWithReasoning(ctx context.Context, db *database.DB, conversationID, projectID string, profile *agents.OrchestratorMarkdown, intent *reasoning.ClientIntent, allowClientReasoning bool) string {
	var ctxOverride, reasoningPref, convPref, playbookPref, projPref string
	if v, ok := modelProfileOverride(ctx); ok && strings.TrimSpace(v) != "" {
		ctxOverride = v
	}
	if ExplicitAIChannel(ctx) == "" && allowClientReasoning && intent != nil {
		reasoningPref = modeltier.ProfileFromReasoning(intent.Mode, intent.Effort)
	}
	if db != nil {
		if cid := strings.TrimSpace(conversationID); cid != "" {
			convPref, _ = db.GetConversationModelProfile(cid)
		}
		if pid := strings.TrimSpace(projectID); pid != "" {
			if proj, err := db.GetProject(pid); err == nil && proj != nil {
				projPref = project.ParseProjectScope(proj.ScopeJSON).DefaultModelProfile
			}
		}
	}
	if profile != nil && profile.PlaybookPolicy != nil {
		playbookPref = profile.PlaybookPolicy.DefaultModelProfile
	}
	return modeltier.EffectiveModelProfile(ctxOverride, reasoningPref, convPref, playbookPref, projPref)
}

// WithAgentProfile 为本次运行显式指定编排配置（主代理 ID），优先于对话与项目上的设置。
// 传入空字符串表示显式使用模式默认主代理（忽略对话与项目设置）。
// 用于批量队列、工作流节点等不经过对话请求体的入口。
func WithAgentProfile(ctx context.Context, profileID string) context.Context {
	return context.WithValue(ctx, agentProfileKey{}, strings.TrimSpace(profileID))
}

func agentProfileOverride(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	v, ok := ctx.Value(agentProfileKey{}).(string)
	return v, ok
}

// ResolveAgentProfileID 解析本次多代理运行使用的编排配置 ID：
// 运行上下文显式指定 > 对话保存的选择 > 项目默认编排配置 > 空（使用模式默认主代理）。
func ResolveAgentProfileID(ctx context.Context, db *database.DB, conversationID, projectID string) string {
	if id, ok := agentProfileOverride(ctx); ok {
		return id
	}
	if db == nil {
		return ""
	}
	if id := strings.TrimSpace(conversationID); id != "" {
		if p, err := db.GetConversationAgentProfile(id); err == nil && strings.TrimSpace(p) != "" {
			return strings.TrimSpace(p)
		}
	}
	if id := strings.TrimSpace(projectID); id != "" {
		if p, err := db.GetProjectDefaultAgentProfile(id); err == nil {
			return strings.TrimSpace(p)
		}
	}
	return ""
}

// SelectAgentProfile 在已加载的 agents 目录中选择编排配置，并返回实际编排模式。
// profileID 非空时必须存在（避免在用户期望的子代理范围之外静默执行），其模式覆盖 requestedMode；
// profileID 为空时返回 requestedMode 的默认主代理（可能为 nil，表示使用内置指令）。
func SelectAgentProfile(load *agents.MarkdownDirLoad, profileID, requestedMode string) (*agents.OrchestratorMarkdown, string, error) {
	mode := config.NormalizeMultiAgentOrchestration(requestedMode)
	profileID = strings.TrimSpace(profileID)
	if profileID == "" {
		return load.DefaultProfile(mode), mode, nil
	}
	if load == nil {
		return nil, mode, fmt.Errorf("编排配置 %s 不可用：未配置 agents 目录", profileID)
	}
	p := load.Profile(profileID)
	if p == nil {
		return nil, mode, fmt.Errorf("编排配置 %s 不存在或未能加载，请在智能体管理中检查，或改选其他编排配置", profileID)
	}
	return p, p.Mode, nil
}

// LookupAgentProfile 供入口层在创建对话前校验编排配置并取得其模式。
func LookupAgentProfile(markdownDir, profileID string) (*agents.OrchestratorMarkdown, error) {
	profileID = strings.TrimSpace(profileID)
	if profileID == "" {
		return nil, nil
	}
	var load *agents.MarkdownDirLoad
	if strings.TrimSpace(markdownDir) != "" {
		var err error
		if load, err = agents.LoadMarkdownAgentsDir(markdownDir); err != nil {
			return nil, err
		}
	}
	p, _, err := SelectAgentProfile(load, profileID, "")
	return p, err
}

// scopeSubAgentsToProfile 按编排配置的子代理白名单收窄可委派的子代理。
func scopeSubAgentsToProfile(subs []config.MultiAgentSubConfig, profile *agents.OrchestratorMarkdown) ([]config.MultiAgentSubConfig, []string, error) {
	if profile == nil || len(profile.SubAgents) == 0 {
		return subs, nil, nil
	}
	out, missing := agents.FilterSubAgents(subs, profile.SubAgents)
	if len(out) == 0 {
		return nil, missing, fmt.Errorf("编排配置 %s 的子代理白名单中没有可用的子代理（未找到：%s）", profile.AgentName, strings.Join(missing, ", "))
	}
	return out, missing, nil
}
