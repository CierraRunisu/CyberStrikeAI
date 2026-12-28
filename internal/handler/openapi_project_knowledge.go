package handler

func projectKnowledgePath() map[string]any {
	parameters := []map[string]any{
		{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "string"}},
	}
	jsonContent := func(schema map[string]any) map[string]any {
		return map[string]any{"application/json": map[string]any{"schema": schema}}
	}
	failure := func(description string) map[string]any {
		return map[string]any{"description": description, "content": jsonContent(map[string]any{"$ref": "#/components/schemas/Error"})}
	}
	version := map[string]any{"type": "integer", "format": "int64", "minimum": 0, "description": "关联版本，首次保存前为 0。"}
	category := map[string]any{
		"type": "object", "required": []string{"category", "count", "missing"},
		"properties": map[string]any{
			"category": map[string]any{"type": "string"},
			"count":    map[string]any{"type": "integer", "minimum": 0},
			"missing":  map[string]any{"type": "boolean"},
		},
	}
	pin := map[string]any{
		"type": "object", "required": []string{"id", "category", "title", "updated_at", "total_runes", "preview", "truncated", "missing"},
		"properties": map[string]any{
			"id":          map[string]any{"type": "string"},
			"category":    map[string]any{"type": "string"},
			"title":       map[string]any{"type": "string"},
			"updated_at":  map[string]any{"type": "string"},
			"total_runes": map[string]any{"type": "integer", "minimum": 0},
			"preview":     map[string]any{"type": "string", "maxLength": projectPreviewLimit},
			"truncated":   map[string]any{"type": "boolean"},
			"missing":     map[string]any{"type": "boolean"},
		},
	}
	view := map[string]any{
		"type":     "object",
		"required": []string{"enabled", "can_edit", "version", "categories", "pinned_items", "preview_limit", "preview_runes", "max_categories", "max_pinned_items"},
		"properties": map[string]any{
			"enabled":          map[string]any{"type": "boolean", "enum": []bool{true}},
			"can_edit":         map[string]any{"type": "boolean", "description": "当前用户能否编辑关联。归档项目只读。"},
			"version":          version,
			"categories":       map[string]any{"type": "array", "items": category},
			"pinned_items":     map[string]any{"type": "array", "items": pin},
			"preview_limit":    map[string]any{"type": "integer", "example": projectPreviewLimit, "description": "全部置顶文档共用的预览字符上限，按 Unicode 码点计。"},
			"preview_runes":    map[string]any{"type": "integer", "minimum": 0, "maximum": projectPreviewLimit},
			"max_categories":   map[string]any{"type": "integer", "example": maxProjectCategories},
			"max_pinned_items": map[string]any{"type": "integer", "example": maxProjectPins},
		},
	}
	disabled := map[string]any{
		"type": "object", "required": []string{"enabled"},
		"properties": map[string]any{"enabled": map[string]any{"type": "boolean", "enum": []bool{false}}},
	}
	update := map[string]any{
		"type": "object", "additionalProperties": false, "required": []string{"version", "categories", "pinned_item_ids"},
		"properties": map[string]any{
			"version":         version,
			"categories":      map[string]any{"type": "array", "maxItems": maxProjectCategories, "items": map[string]any{"type": "string", "minLength": 1}, "description": "知识库一级分类的完整名称。"},
			"pinned_item_ids": map[string]any{"type": "array", "maxItems": maxProjectPins, "items": map[string]any{"type": "string", "minLength": 1}, "description": "按置顶顺序提交知识条目 ID。"},
		},
	}
	return map[string]any{
		"get": map[string]any{
			"tags": []string{"项目管理"}, "summary": "读取项目知识关联", "operationId": "getProjectKnowledge",
			"description": "需要该项目的 project:read 和知识库的 knowledge:read 权限。返回关联目录和置顶文档预览，失效引用标记为 missing。知识库未启用时仅返回 enabled=false。",
			"parameters":  parameters,
			"responses": map[string]any{
				"200": map[string]any{"description": "项目知识关联或知识库停用状态", "content": jsonContent(map[string]any{"oneOf": []map[string]any{view, disabled}})},
				"401": failure("未授权"),
				"403": failure("无权读取项目或知识库"),
				"404": failure("项目不存在"),
				"500": failure("访问项目知识失败"),
			},
		},
		"put": map[string]any{
			"tags": []string{"项目管理"}, "summary": "替换项目知识关联", "operationId": "replaceProjectKnowledge",
			"description": "需要该项目的 project:read、project:write 和知识库的 knowledge:read 权限。提交最近读取的 version 及两个完整数组，请求体最多 64 KiB。空数组清空对应关联。先校验数组长度，再按首次出现顺序去重。可保留已有的失效引用。保存后版本加一，不修改共享知识原文或全局检索范围。",
			"parameters":  parameters,
			"requestBody": map[string]any{"required": true, "content": jsonContent(update)},
			"responses": map[string]any{
				"200": map[string]any{"description": "已保存的关联、版本和预览", "content": jsonContent(view)},
				"400": failure("请求格式无效、超出限制或新增引用不存在"),
				"401": failure("未授权"),
				"403": failure("无权读写项目或读取知识库"),
				"404": failure("项目不存在"),
				"409": failure("项目已归档或关联版本已变更，请重新读取项目知识"),
				"500": failure("访问项目知识失败"),
				"503": failure("知识库未启用"),
			},
		},
	}
}
