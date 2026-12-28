package knowledge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"cyberstrike-ai/internal/knowledge/taxonomy"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"
	"cyberstrike-ai/internal/promptguard"

	"go.uber.org/zap"
)

// ProjectKnowledgeLinks describes the knowledge categories and pinned item IDs
// linked to the conversation's bound project or an explicitly requested project.
type ProjectKnowledgeLinks struct {
	ProjectID           string
	ProjectName         string
	BoundToConversation bool
	Categories          []string
	PinnedItemIDs       []string
}

// ProjectLinkResolver resolves project-linked knowledge references for MCP tool calls.
// When requireProject is false and no project is bound (or the caller lacks project:read),
// it should return (nil, nil) so global knowledge tools still operate normally.
type ProjectLinkResolver func(ctx context.Context, explicitProject string, requireProject bool) (*ProjectKnowledgeLinks, error)

type toolConfig struct {
	projectResolver ProjectLinkResolver
}

// ToolOption customizes built-in knowledge MCP tool registration.
type ToolOption func(*toolConfig)

// WithProjectLinkResolver wires project-linked knowledge resolution into built-in knowledge tools.
func WithProjectLinkResolver(fn ProjectLinkResolver) ToolOption {
	return func(cfg *toolConfig) {
		cfg.projectResolver = fn
	}
}

func toolTextResult(text string, isError bool) *mcp.ToolResult {
	return &mcp.ToolResult{
		Content: []mcp.Content{{Type: "text", Text: text}},
		IsError: isError,
	}
}

func toolStringArg(args map[string]interface{}, key string) string {
	v, _ := args[key].(string)
	return strings.TrimSpace(v)
}

func toolExactStringArg(args map[string]interface{}, key string) string {
	v, _ := args[key].(string)
	if strings.TrimSpace(v) == "" {
		return ""
	}
	return v
}

func toolIntArg(args map[string]interface{}, key string, def int) int {
	switch n := args[key].(type) {
	case float64:
		return int(n)
	case int:
		return n
	case int64:
		return int(n)
	default:
		return def
	}
}

func toolBoolArg(args map[string]interface{}, key string) (val bool, present bool) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return false, false
	}
	b, isBool := raw.(bool)
	return b, isBool
}

// RegisterKnowledgeTool 注册知识检索、目录枚举与全文读取工具到 MCP 服务器。
func RegisterKnowledgeTool(
	mcpServer *mcp.Server,
	retriever *Retriever,
	manager *Manager,
	logger *zap.Logger,
	opts ...ToolOption,
) {
	var cfg toolConfig
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	RegisterTaxonomyTool(mcpServer, logger)

	// 1. 获取所有可用的风险类型（一级分类）列表
	listRiskTypesTool := mcp.Tool{
		Name:             builtin.ToolListKnowledgeRiskTypes,
		Description:      "获取知识库中所有可用的一级分类 / 风险类型（risk_type）列表。在搜索或浏览知识库前，可先调用此工具查看全部分类名称，再配合 " + builtin.ToolListKnowledgeItems + " 或 " + builtin.ToolSearchKnowledgeBase + " 按分类精确检索。",
		ShortDescription: "获取知识库中所有可用的一级分类（风险类型）列表",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
			"required":   []string{},
		},
	}

	mcpServer.RegisterTool(listRiskTypesTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if manager == nil {
			return toolTextResult("错误: 知识库未启用", true), nil
		}
		categories, err := manager.GetCategories()
		if err != nil {
			logger.Error("获取风险类型列表失败", zap.Error(err))
			return toolTextResult(fmt.Sprintf("获取风险类型列表失败: %v", err), true), nil
		}
		if len(categories) == 0 {
			return toolTextResult("知识库中暂无风险类型。", false), nil
		}

		var linked *ProjectKnowledgeLinks
		if cfg.projectResolver != nil {
			linked, _ = cfg.projectResolver(ctx, "", false)
		}

		var resultText strings.Builder
		resultText.WriteString(fmt.Sprintf("知识库中共有 %d 个风险类型：\n\n", len(categories)))
		for i, category := range categories {
			tag := ""
			if linked != nil && slices.Contains(linked.Categories, category) {
				tag = " [当前项目已关联]"
			}
			resultText.WriteString(fmt.Sprintf("%d. %s%s\n", i+1, category, tag))
		}
		if linked != nil && len(linked.Categories) > 0 {
			resultText.WriteString(fmt.Sprintf("\n当前项目（%s）已关联分类：%s。", linked.ProjectName, strings.Join(linked.Categories, "、")))
		}
		resultText.WriteString("\n提示：可调用 " + builtin.ToolListKnowledgeItems + " 枚举指定分类或当前项目关联目录下的文档清单，或在调用 " + builtin.ToolSearchKnowledgeBase + " 时传入 risk_type / project_only 缩小检索范围。")
		return toolTextResult(resultText.String(), false), nil
	})
	logger.Debug("风险类型列表工具已注册", zap.String("toolName", listRiskTypesTool.Name))

	// 2. 枚举知识库条目（优先支持项目置顶/关联目录浏览，同时保留常规全局目录枚举与关键字筛选）
	listItemsTool := mcp.Tool{
		Name: builtin.ToolListKnowledgeItems,
		Description: "列出知识库中的文档清单（标题、ID、所属分类、字符长度与更新时间，不依赖向量嵌入索引）。" +
			"若当前对话已绑定关联了知识的项目且未指定过滤条件，默认优先列出该项目的置顶文档与已关联目录下的文档；" +
			"也可传 category 浏览任意分类目录、传 search 按关键字检索标题或正文，或设 project_only=true 仅在项目关联知识内筛选。拿到文档 ID 后可调用 " + builtin.ToolGetKnowledgeItem + " 读取全文。",
		ShortDescription: "列出项目关联或指定知识分类下的文档清单",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"category": map[string]interface{}{
					"type":        "string",
					"description": "可选：按一级分类（目录名）精确筛选文档列表。",
				},
				"search": map[string]interface{}{
					"type":        "string",
					"description": "可选：按关键字匹配文档标题、分类或正文内容。",
				},
				"project_only": map[string]interface{}{
					"type":        "boolean",
					"description": "可选：设为 true 时仅列出当前项目（或 project_id 指定项目）已置顶文档及已关联目录下的文档；显式设为 false 时浏览全局共享知识库。",
				},
				"project_id": map[string]interface{}{
					"type":        "string",
					"description": "可选：未绑定项目的对话可通过项目 ID 或精确项目名称查看该项目的关联知识清单。",
				},
				"limit": map[string]interface{}{
					"type":        "integer",
					"minimum":     1,
					"maximum":     100,
					"default":     20,
					"description": "可选：单页返回的最大文档条数（默认 20，最大 100）。",
				},
				"offset": map[string]interface{}{
					"type":        "integer",
					"minimum":     0,
					"default":     0,
					"description": "可选：分页起始偏移量（默认 0）。",
				},
			},
			"required": []string{},
		},
	}

	mcpServer.RegisterTool(listItemsTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if manager == nil {
			return toolTextResult("错误: 知识库未启用", true), nil
		}
		category := toolExactStringArg(args, "category")
		search := toolStringArg(args, "search")
		explicitProject := toolStringArg(args, "project_id")
		projectOnly, hasProjectOnly := toolBoolArg(args, "project_only")
		limit := min(max(toolIntArg(args, "limit", 20), 1), 100)
		offset := max(toolIntArg(args, "offset", 0), 0)

		requireProject := projectOnly || explicitProject != ""
		var links *ProjectKnowledgeLinks
		if cfg.projectResolver != nil {
			var err error
			links, err = cfg.projectResolver(ctx, explicitProject, requireProject)
			if err != nil {
				return toolTextResult("错误: "+err.Error(), true), nil
			}
		} else if requireProject {
			return toolTextResult("错误: 当前环境未启用项目知识关联解析", true), nil
		}

		projectHasLinks := links != nil && (len(links.Categories) > 0 || len(links.PinnedItemIDs) > 0)
		// Default to project scope when explicitly requested, project_id was passed,
		// or no filter was given inside a bound project that actually has linked knowledge.
		useProjectScope := projectOnly || (explicitProject != "" && (!hasProjectOnly || projectOnly)) ||
			(!hasProjectOnly && category == "" && search == "" && projectHasLinks)

		if useProjectScope {
			if links == nil {
				return toolTextResult("错误: 当前对话未绑定项目；请传入 project_id，或将 project_only 设为 false 浏览全局共享知识库。", true), nil
			}
			if !projectHasLinks {
				return toolTextResult(fmt.Sprintf("项目「%s」（%s）当前尚未关联任何知识目录或置顶文档。可去掉 project_only（或设为 false）浏览全局共享知识库。", links.ProjectName, links.ProjectID), false), nil
			}
		}

		var body strings.Builder
		if useProjectScope && offset == 0 && category == "" && search == "" && len(links.PinnedItemIDs) > 0 {
			refs, err := manager.ProjectReferences(ctx, nil, links.PinnedItemIDs, 0)
			if err != nil {
				return toolTextResult(fmt.Sprintf("读取项目置顶知识项失败: %v", err), true), nil
			}
			activePins := 0
			for _, pin := range refs.PinnedItems {
				if !pin.Missing {
					activePins++
				}
			}
			if activePins > 0 {
				fmt.Fprintf(&body, "项目「%s」已置顶文档（%d 篇）：\n", links.ProjectName, activePins)
				for i, pin := range refs.PinnedItems {
					if pin.Missing {
						continue
					}
					fmt.Fprintf(&body, "%d. [%s] %s (ID: %s, %d 字符, 更新: %s) [项目置顶]\n",
						i+1, pin.Category, pin.Title, pin.ID, pin.TotalRunes, pin.UpdatedAt)
				}
				body.WriteString("\n")
			}
		}

		q := CatalogQuery{
			Category: category,
			Search:   search,
			Limit:    limit,
			Offset:   offset,
		}
		if useProjectScope {
			q.RestrictToAllowed = true
			q.AllowedCategories = links.Categories
			q.AllowedItemIDs = links.PinnedItemIDs
		}

		page, err := manager.QueryCatalog(ctx, q)
		if err != nil {
			logger.Error("枚举知识库条目失败", zap.Error(err))
			return toolTextResult(fmt.Sprintf("枚举知识库条目失败: %v", err), true), nil
		}

		scopeLabel := "全局共享知识库"
		if useProjectScope && links != nil {
			scopeLabel = fmt.Sprintf("项目「%s」关联范围（关联目录 %d 个，置顶 %d 篇）", links.ProjectName, len(links.Categories), len(links.PinnedItemIDs))
		}
		fmt.Fprintf(&body, "检索范围：%s\n", scopeLabel)
		if len(page.Items) == 0 {
			body.WriteString("未找到匹配的文档条目。")
			if useProjectScope {
				body.WriteString(" 如需扩大到全局共享知识库，请传 project_only=false 或先调用 " + builtin.ToolListKnowledgeRiskTypes + "。")
			}
		} else {
			fmt.Fprintf(&body, "共匹配 %d 篇文档（当前显示 %d..%d）：\n", page.Total, offset+1, offset+len(page.Items))
			for i, item := range page.Items {
				var tags []string
				if links != nil {
					if slices.Contains(links.PinnedItemIDs, item.ID) {
						tags = append(tags, "项目置顶")
					}
					if slices.Contains(links.Categories, item.Category) {
						tags = append(tags, "项目关联目录")
					}
				}
				tagSuffix := ""
				if len(tags) > 0 {
					tagSuffix = " [" + strings.Join(tags, " / ") + "]"
				}
				fmt.Fprintf(&body, "%d. [%s] %s (ID: %s, %d 字符, 更新: %s)%s\n",
					offset+i+1, item.Category, item.Title, item.ID, item.TotalRunes, item.UpdatedAt, tagSuffix)
			}
			if offset+len(page.Items) < page.Total {
				fmt.Fprintf(&body, "\n（仍有 %d 篇未显示，传 offset=%d 可继续翻页）", page.Total-(offset+len(page.Items)), offset+len(page.Items))
			}
		}
		body.WriteString("\n提示：调用 " + builtin.ToolGetKnowledgeItem + "(id=\"...\") 读取指定文档完整正文。")

		env := promptguard.NewEnvelope()
		return toolTextResult(env.Intro()+"\n"+env.Wrap("knowledge_items", strings.TrimSpace(body.String())), false), nil
	})
	logger.Debug("知识目录枚举工具已注册", zap.String("toolName", listItemsTool.Name))

	// 3. 按 ID 分段精读单篇知识文档全文
	getItemTool := mcp.Tool{
		Name: builtin.ToolGetKnowledgeItem,
		Description: "按知识项 ID 读取文档原文（支持长文档按 offset_runes / max_runes 分段读取，不依赖向量检索）。" +
			"适用于阅读项目置顶文档的截断剩余部分、项目关联目录下的合同/联系人/架构设计原文，或语义检索命中文档的完整上下文。",
		ShortDescription: "按 ID 读取知识库文档全文（支持分段）",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"id": map[string]interface{}{
					"type":        "string",
					"description": "知识项 ID（来自项目关联知识索引、" + builtin.ToolListKnowledgeItems + " 或 " + builtin.ToolSearchKnowledgeBase + " 输出）。",
				},
				"offset_runes": map[string]interface{}{
					"type":        "integer",
					"minimum":     0,
					"default":     0,
					"description": "可选：起始字符偏移量（按 Unicode 字符计，默认 0）。长文档或已预览前 4096 字符时可从断点继续读取。",
				},
				"max_runes": map[string]interface{}{
					"type":        "integer",
					"minimum":     200,
					"maximum":     32000,
					"default":     8000,
					"description": "可选：本次最多返回的字符数（默认 8000，最大 32000）。",
				},
			},
			"required": []string{"id"},
		},
	}

	mcpServer.RegisterTool(getItemTool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if manager == nil {
			return toolTextResult("错误: 知识库未启用", true), nil
		}
		id := toolStringArg(args, "id")
		if id == "" {
			return toolTextResult("错误: 参数 id 不能为空", true), nil
		}
		offsetRunes := max(toolIntArg(args, "offset_runes", 0), 0)
		maxRunes := min(max(toolIntArg(args, "max_runes", 8000), 200), 32000)

		win, err := manager.ReadItemWindow(ctx, id, offsetRunes, maxRunes)
		if errors.Is(err, ErrKnowledgeItemNotFound) {
			return toolTextResult(fmt.Sprintf("未找到 ID 为 %q 的知识文档，请先调用 %s 核对最新 ID。", id, builtin.ToolListKnowledgeItems), true), nil
		}
		if err != nil {
			logger.Error("读取知识文档失败", zap.String("id", id), zap.Error(err))
			return toolTextResult(fmt.Sprintf("读取知识文档失败: %v", err), true), nil
		}

		endRune := win.OffsetRunes + win.ReturnedRunes
		var body strings.Builder
		fmt.Fprintf(&body, "来源: [%s] %s (ID: %s)\n更新时间: %s\n字符范围: %d..%d / 共 %d 字符\n\n",
			win.Category, win.Title, win.ID, win.UpdatedAt, win.OffsetRunes, endRune, win.TotalRunes)
		if win.TotalRunes == 0 {
			body.WriteString("（文档内容为空）")
		} else if win.ReturnedRunes == 0 && win.OffsetRunes >= win.TotalRunes {
			fmt.Fprintf(&body, "（offset_runes=%d 已达到或超过文档总长度 %d）", offsetRunes, win.TotalRunes)
		} else {
			body.WriteString(win.Content)
		}
		if win.HasMore {
			fmt.Fprintf(&body, "\n\n（文档尚未读完，继续读取请调用 %s(id=%q, offset_runes=%d, max_runes=%d)）",
				builtin.ToolGetKnowledgeItem, win.ID, endRune, maxRunes)
		}

		env := promptguard.NewEnvelope()
		return toolTextResult(env.Intro()+"\n"+env.Wrap("knowledge_item", body.String()), false), nil
	})
	logger.Debug("知识全文读取工具已注册", zap.String("toolName", getItemTool.Name))

	// 4. 向量语义搜索知识库（兼容原有全局/单分类检索，新增 project_only / project_id 项目范围过滤）
	searchTool := mcp.Tool{
		Name: builtin.ToolSearchKnowledgeBase,
		Description: "在知识库中进行向量语义检索。当你需要查找特定漏洞利用/检测方法论，或在大量关联项目文档中按语义定位相关片段时使用。" +
			"默认检索全局共享知识库；在绑定项目的对话中设 project_only=true（或传入 project_id）可仅在该项目的关联目录与置顶文档内检索；" +
			"若需确定性列出目录文件或阅读整篇文档，请配合 " + builtin.ToolListKnowledgeItems + " 与 " + builtin.ToolGetKnowledgeItem + "。",
		ShortDescription: "搜索知识库中的安全与项目知识（向量语义检索）",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"query": map[string]interface{}{
					"type":        "string",
					"description": "搜索查询内容，描述想要查找的安全知识或项目资料主题。",
				},
				"risk_type": map[string]interface{}{
					"type":        "string",
					"description": "可选：指定一级分类 / 风险类型（如：SQL注入、XSS，或项目关联目录名）。不指定则按全局或 project_only 范围检索。",
				},
				"project_only": map[string]interface{}{
					"type":        "boolean",
					"description": "可选：设为 true 时仅在当前项目（或 project_id 指定项目）关联的知识目录与置顶文档内做语义检索。",
				},
				"project_id": map[string]interface{}{
					"type":        "string",
					"description": "可选：未绑定项目的对话可指定项目 ID 或精确项目名称，在该项目的关联知识范围内做语义检索。",
				},
			},
			"required": []string{"query"},
		},
	}

	searchHandler := func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
		if retriever == nil {
			return toolTextResult("错误: 知识库向量检索器未就绪；可改用 "+builtin.ToolListKnowledgeItems+" 与 "+builtin.ToolGetKnowledgeItem+" 直接浏览和读取文档。", true), nil
		}
		query := toolStringArg(args, "query")
		if query == "" {
			return toolTextResult("错误: 查询参数不能为空", true), nil
		}
		riskType := toolExactStringArg(args, "risk_type")
		explicitProject := toolStringArg(args, "project_id")
		projectOnly, hasProjectOnly := toolBoolArg(args, "project_only")
		scopeToProject := projectOnly || (explicitProject != "" && (!hasProjectOnly || projectOnly))

		searchReq := &SearchRequest{
			Query:    query,
			RiskType: riskType,
			TopK:     5,
		}
		if scopeToProject {
			if cfg.projectResolver == nil {
				return toolTextResult("错误: 当前环境未启用项目知识关联解析", true), nil
			}
			links, err := cfg.projectResolver(ctx, explicitProject, true)
			if err != nil {
				return toolTextResult("错误: "+err.Error(), true), nil
			}
			if links == nil {
				return toolTextResult("错误: 当前对话未绑定项目；请传入 project_id 或将 project_only 设为 false。", true), nil
			}
			if len(links.Categories) == 0 && len(links.PinnedItemIDs) == 0 {
				return toolTextResult(fmt.Sprintf("项目「%s」（%s）当前尚未关联任何知识目录或置顶文档；如需检索全局共享知识库，请将 project_only 设为 false。", links.ProjectName, links.ProjectID), false), nil
			}
			searchReq.RestrictToScope = true
			searchReq.Categories = links.Categories
			searchReq.AllowedItemIDs = links.PinnedItemIDs
		}

		logger.Info("执行知识库检索",
			zap.String("query", query),
			zap.String("riskType", riskType),
			zap.Bool("projectOnly", scopeToProject),
		)

		results, err := retriever.Search(ctx, searchReq)
		if err != nil {
			logger.Error("知识库检索失败", zap.Error(err))
			return toolTextResult(fmt.Sprintf("检索失败: %v", err), true), nil
		}

		if len(results) == 0 {
			hint := fmt.Sprintf("未找到与查询 '%s' 相关的知识。建议：\n1. 尝试使用不同的关键词\n2. 调用 %s 枚举目录并配合 %s 直接阅读原文\n3. 检查分类/风险类型或索引状态",
				query, builtin.ToolListKnowledgeItems, builtin.ToolGetKnowledgeItem)
			if scopeToProject {
				hint += "\n4. 当前启用了 project_only=true，如需检索全局共享知识库可设为 false"
			}
			return toolTextResult(hint, false), nil
		}

		// 按余弦相似度（Score）降序
		sort.Slice(results, func(i, j int) bool {
			return results[i].Score > results[j].Score
		})

		type itemGroup struct {
			itemID   string
			results  []*RetrievalResult
			maxScore float64
		}
		itemGroups := make([]*itemGroup, 0)
		itemMap := make(map[string]*itemGroup)

		for _, result := range results {
			itemID := result.Item.ID
			group, exists := itemMap[itemID]
			if !exists {
				group = &itemGroup{
					itemID:   itemID,
					results:  make([]*RetrievalResult, 0),
					maxScore: result.Score,
				}
				itemMap[itemID] = group
				itemGroups = append(itemGroups, group)
			}
			group.results = append(group.results, result)
			if result.Score > group.maxScore {
				group.maxScore = result.Score
			}
		}

		sort.Slice(itemGroups, func(i, j int) bool {
			return itemGroups[i].maxScore > itemGroups[j].maxScore
		})

		retrievedItemIDs := make([]string, 0, len(itemGroups))
		var resultText strings.Builder
		resultText.WriteString(fmt.Sprintf("找到 %d 条相关知识片段：\n\n", len(results)))

		resultIndex := 1
		for _, group := range itemGroups {
			itemResults := group.results
			mainResult := itemResults[0]
			maxScore := mainResult.Score
			for _, result := range itemResults {
				if result.Score > maxScore {
					maxScore = result.Score
					mainResult = result
				}
			}

			sort.Slice(itemResults, func(i, j int) bool {
				return itemResults[i].Chunk.ChunkIndex < itemResults[j].Chunk.ChunkIndex
			})

			resultText.WriteString(fmt.Sprintf("--- 结果 %d (相似度: %.2f%%) ---\n",
				resultIndex, mainResult.Similarity*100))
			resultText.WriteString(fmt.Sprintf("来源: [%s] %s (ID: %s)\n", mainResult.Item.Category, mainResult.Item.Title, mainResult.Item.ID))

			if len(itemResults) == 1 {
				resultText.WriteString(fmt.Sprintf("内容片段:\n%s\n", mainResult.Chunk.ChunkText))
			} else {
				resultText.WriteString("内容片段（按文档顺序）:\n")
				for i, result := range itemResults {
					marker := ""
					if result.Chunk.ID == mainResult.Chunk.ID {
						marker = " [主匹配]"
					}
					resultText.WriteString(fmt.Sprintf("  [片段 %d%s]\n%s\n", i+1, marker, result.Chunk.ChunkText))
				}
			}
			resultText.WriteString("\n")

			if !contains(retrievedItemIDs, group.itemID) {
				retrievedItemIDs = append(retrievedItemIDs, group.itemID)
			}
			resultIndex++
		}

		resultText.WriteString("提示：如需阅读某篇来源文档的完整上下文，可调用 " + builtin.ToolGetKnowledgeItem + "(id=\"...\")。\n")

		if len(retrievedItemIDs) > 0 {
			metadataJSON, _ := json.Marshal(map[string]interface{}{
				"_metadata": map[string]interface{}{
					"retrievedItemIDs": retrievedItemIDs,
				},
			})
			resultText.WriteString(fmt.Sprintf("\n<!-- METADATA: %s -->", string(metadataJSON)))
		}

		return toolTextResult(resultText.String(), false), nil
	}

	mcpServer.RegisterTool(searchTool, searchHandler)
	logger.Debug("知识检索工具已注册", zap.String("toolName", searchTool.Name))
}

// RegisterTaxonomyTool is independent of vector search and its configuration.
func RegisterTaxonomyTool(server *mcp.Server, logger *zap.Logger) {
	server.RegisterTool(mcp.Tool{
		Name:             builtin.ToolLookupSecurityTaxonomy,
		Description:      "离线查询 WSTG、CWE 或 MITRE ATT&CK 分类编号与简述，用于标注和核对报告。",
		ShortDescription: "查询安全分类编号与简述",
		Annotations:      map[string]bool{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false},
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"source": map[string]any{"type": "string", "enum": []string{"wstg", "cwe", "attack"}},
				"query":  map[string]any{"type": "string", "description": "完整编号或以空格分隔的关键词"},
				"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": 20, "default": 5},
			},
			"required": []string{"source", "query"},
		},
	}, func(_ context.Context, args map[string]any) (*mcp.ToolResult, error) {
		result := func(text string, isError bool) *mcp.ToolResult {
			return &mcp.ToolResult{Content: []mcp.Content{{Type: "text", Text: text}}, IsError: isError}
		}
		source, _ := args["source"].(string)
		source = strings.ToLower(strings.TrimSpace(source))
		if source != "wstg" && source != "cwe" && source != "attack" {
			return result("source 必须为 wstg、cwe 或 attack。", true), nil
		}
		query, _ := args["query"].(string)
		if strings.TrimSpace(query) == "" {
			return result("query 不能为空。", true), nil
		}
		pack, err := taxonomy.Default()
		if err != nil {
			logger.Error("加载离线分类失败", zap.Error(err))
			return result("离线分类暂不可用。", true), nil
		}
		var limit int
		switch n := args["limit"].(type) {
		case float64:
			if n > 0 {
				limit = int(min(n, 20))
			}
		case int:
			limit = n
		}
		entries := pack.Search(source, query, limit)
		if len(entries) == 0 {
			return result("没有匹配的分类条目。", false), nil
		}
		var body strings.Builder
		for _, entry := range entries {
			fmt.Fprintf(&body, "- %s · %s\n  %s\n", entry.ID, entry.Title, entry.Summary)
		}
		env := promptguard.NewEnvelope()
		return result(env.Intro()+"\n"+env.Wrap("security_taxonomy", strings.TrimSpace(body.String())), false), nil
	})
}

// contains 检查切片是否包含元素
func contains(slice []string, item string) bool {
	for _, s := range slice {
		if s == item {
			return true
		}
	}
	return false
}

// GetRetrievalMetadata 从工具调用中提取检索元数据（用于日志记录）
func GetRetrievalMetadata(args map[string]interface{}) (query string, riskType string) {
	if q, ok := args["query"].(string); ok {
		query = q
	}
	if rt, ok := args["risk_type"].(string); ok {
		riskType = rt
	}
	return
}

// FormatRetrievalResults 格式化检索结果为字符串（用于日志）
func FormatRetrievalResults(results []*RetrievalResult) string {
	if len(results) == 0 {
		return "未找到相关结果"
	}

	var builder strings.Builder
	builder.WriteString(fmt.Sprintf("检索到 %d 条结果:\n", len(results)))

	itemIDs := make(map[string]bool)
	for i, result := range results {
		builder.WriteString(fmt.Sprintf("%d. [%s] %s (相似度: %.2f%%)\n",
			i+1, result.Item.Category, result.Item.Title, result.Similarity*100))
		itemIDs[result.Item.ID] = true
	}

	ids := make([]string, 0, len(itemIDs))
	for id := range itemIDs {
		ids = append(ids, id)
	}
	idsJSON, _ := json.Marshal(ids)
	builder.WriteString(fmt.Sprintf("\n检索到的知识项ID: %s", string(idsJSON)))

	return builder.String()
}
