# Knowledge Base

[中文](../zh-CN/knowledge-base.md)

The knowledge base turns local security notes, playbooks, vulnerability guides, and organizational standards into retrievable context for Agents.

## Enable

```yaml
knowledge:
  enabled: true
  base_path: knowledge_base
  embedding:
    provider: openai
    model: text-embedding-v4
database:
  knowledge_db_path: data/knowledge.db
```

Keep the knowledge DB separate when you want portable reusable indexes.

## Project Knowledge

Open **Project Knowledge** in a project's details to link background documents from the shared library (such as engagement scope notes, points of contact for reporting, and target architecture or API docs) directly to a project. Linked references are available on the project page and are automatically exposed to chats, batch tasks, workflows, and deep assessments bound to the project—without duplicating the library or altering global search results.

1. Link a top-level folder (a knowledge base category), or search for a document and pin it directly. Each project supports up to 32 linked categories and 16 pinned documents. You can pin documents without linking their folders.
2. Select **Save changes** in the picker. Pinned previews share a 4,096-character budget from top to bottom (both on the project page and when injected inside a `CSAI_DATA` data envelope into project-bound AI sessions and deep assessments, without overriding operator `scope_json` boundaries). Linked folders inject only folder names and document counts to avoid context bloat; the agent can enumerate and read full documents on demand via `list_knowledge_items` and `get_knowledge_item`, or run project-scoped semantic search via `search_knowledge_base(project_only=true)`.
3. The project page saves changes immediately when you reorder pins, unpin a document, or unlink a folder. Unlinking leaves the original documents intact. Stale references are flagged in the UI for manual cleanup and automatically skipped in model prompts.

Viewing and prompt injection both require `project:read` on the project and `knowledge:read` on the knowledge base. Editing also requires `project:write`. Archived projects are read-only and skip automatic prompt injection. Linking a document preserves its existing permissions and does not make it private to the project.

## Internal Pipeline

```mermaid
flowchart LR
    F["Markdown / Web item"] --> M["Manager"]
    M --> C["Chunker"]
    C --> E["Embedding"]
    E --> V["SQLite Vector Index"]
    Q["Agent query"] --> MQ["MultiQuery"]
    MQ --> V
    V --> R["Rerank"]
    R --> P["Post-process"]
    P --> A["Agent context"]
```

Quality depends on source structure, chunk size, embedding quality, and rerank behavior.

## Content Writing

Bad:

```text
SQL injection is dangerous. Use sqlmap. Filter input.
```

Better:

```markdown
# MySQL UNION Injection Verification

## Preconditions
- Parameter is concatenated into SELECT.

## Steps
1. Use `order by` to infer column count.
2. Use `union select null,...` to find reflection.
3. Use read-only functions to confirm DB type.

## False Positives
- WAF error page.
- Generic error page.

## Fix
- Parameterized queries.
- Least DB privilege.
```

Structured headings and concrete steps improve chunking and retrieval.

## Tuning

Use a fixed test query set, then change one variable at a time:

- empty results: lower `similarity_threshold`, verify indexing;
- wrong topic: improve titles and category/risk type;
- broken context: tune `chunk_size` and `chunk_overlap`;
- noisy results: raise threshold or fix rerank;
- high cost: lower `multi_query.max_queries`, `prefetch_top_k`, or `top_k`.

## MCP Tools

Enabled KB registers tools such as:

- `list_knowledge_risk_types`: list top-level categories (annotating project-linked folders when bound to a project);
- `list_knowledge_items`: enumerate project-linked or global category documents with keyword filtering and pagination;
- `get_knowledge_item`: read full document text by ID with `offset_runes` / `max_runes` segmentation;
- `search_knowledge_base`: semantic vector search across the global library, a specific `risk_type`, or the bound project's linked references (`project_only=true`).

Prompt roles to query the KB before giving vulnerability validation or remediation advice when unsure.

## Retrieval Logs

Use logs to improve content:

- frequent no-results queries: missing content or synonyms;
- low scores: titles/terms mismatch;
- duplicate hits: merge or categorize docs;
- Agent ignores results: output may be too long or not actionable.

## Source Anchors

- Manager: `internal/knowledge/manager.go`
- Index pipeline: `internal/knowledge/index_pipeline.go`
- Chunking: `internal/knowledge/splitter.go`
- Retriever: `internal/knowledge/retriever.go`
- Native retrieval pipeline: `internal/knowledge/retrieve_chain.go`
- Rerank: `internal/knowledge/rerank_http.go`
- MCP tools: `internal/knowledge/tool.go`
