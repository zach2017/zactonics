# API Reference

Base URL (default): `http://127.0.0.1:3000`  
Content-Type for all `POST` requests: `application/json`

---

## Error Format

All error responses share a consistent JSON envelope:

```json
{
  "error": {
    "code": "NOT_FOUND",
    "message": "document 'missing-id' was not found"
  }
}
```

| HTTP Status | Error `code` | Cause |
| --- | --- | --- |
| `400 Bad Request` | `BAD_REQUEST` | Missing or empty `content`/`query`/`question`/`request`/`message`, empty batch, or non-finite floats (`NaN`/`Infinity`) |
| `400 Bad Request` | `DIMENSION_MISMATCH` | Caller-supplied `embedding` length does not match `VECTOR_DIM` |
| `404 Not Found` | `NOT_FOUND` | Document ID or chat `session_id` does not exist |
| `500 Internal Server Error` | `STORAGE_ERROR` | Failed reading/writing the persistence file |

---

## Metadata Filtering Rules

Endpoints that accept `"filter": { ... }` (`/search`, `/check`, `/ask`, `/chat`) require **all** key-value pairs in `filter` to match a document's `metadata`:

- **Strings**: ASCII case-insensitive equality (`{"category": "Policy"}` matches `"policy"`).
- **Numbers / Booleans**: Exact JSON equality (`{"version": 2}`, `{"public": true}`).
- **Arrays**: If the document stores a JSON array (e.g. `"tags": ["rust", "api"]`), a scalar filter like `{"tags": "rust"}` matches when the array contains that element.

---

## Utility & Playground Endpoints

### `GET /`
Returns a JSON directory of all available endpoints and the crate version.

### `GET /ui` and `GET /client`
Serves the self-contained single-file Tailwind CSS, JavaScript, and SVG interactive client ([static/index.html](../static/index.html)) with full CRUD controls, readable/raw JSON toggles, live pipeline + 4 educational SVG flow diagrams, example chat questions, reference links, and middle-school explainer popups.

### `GET /docs/{slug}`
Serves formatted HTML views of the repository documentation (`readme`, `how-it-works`, `api-reference`, `rust-guide`).

### `GET /health`
Readiness check.

**Response (`200 OK`):**
```json
{
  "status": "ok",
  "service": "rustdemovectordb",
  "version": "0.1.0",
  "document_count": 8,
  "dimensions": 768,
  "storage": "file:data/vectordb.json"
}
```

### `GET /stats`
Database metrics, category distribution, and estimated vector memory footprint.

**Response (`200 OK`):**
```json
{
  "document_count": 8,
  "dimensions": 768,
  "vector_memory_bytes": 24576,
  "categories": {
    "billing": 2,
    "engineering": 2,
    "policy": 2,
    "support": 2
  },
  "active_chat_sessions": 1,
  "storage": "file:data/vectordb.json"
}
```

---

## Document Management Endpoints

### `POST /documents`
Inserts a new document (`201 Created`) or overwrites an existing document with the same `id` (`200 OK`).

**Request Body:**

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `id` | `string` | No | Custom document ID (auto-generated UUID v4 if omitted) |
| `title` | `string` | No | Optional title (included when computing the local embedding) |
| `content` | `string` | **Yes** | Non-empty document text |
| `metadata` | `object` | No | Arbitrary JSON key-value pairs for filtering & citations |
| `embedding` | `number[]` | No | Pre-computed vector of length `VECTOR_DIM` (automatically L2-normalized) |

**Example Request:**
```json
{
  "id": "policy-refund",
  "title": "Customer Refund Policy",
  "content": "Customers may request a full refund within 30 days of purchase by emailing billing@example.com.",
  "metadata": {
    "category": "policy",
    "tags": ["refund", "billing"]
  }
}
```

**Response (`201 Created` or `200 OK`):**
```json
{
  "updated": false,
  "document": {
    "id": "policy-refund",
    "title": "Customer Refund Policy",
    "content": "Customers may request a full refund within 30 days of purchase by emailing billing@example.com.",
    "metadata": {
      "category": "policy",
      "tags": ["refund", "billing"]
    },
    "dimensions": 768,
    "created_at": 1798576000,
    "updated_at": 1798576000
  }
}
```

---

### `POST /documents/batch`
Inserts or updates multiple documents in a single atomic disk write. All documents are validated before mutating state.

**Request Body:**
```json
{
  "documents": [
    { "id": "doc-1", "title": "Title 1", "content": "First fact..." },
    { "id": "doc-2", "title": "Title 2", "content": "Second fact..." }
  ]
}
```

**Response (`201 Created`):**
```json
{
  "inserted": 2,
  "updated": 0,
  "ids": ["doc-1", "doc-2"]
}
```

---

### `POST /documents/ingest`
Splits a long document into overlapping chunks and indexes every chunk as `<parent_id>#chunk-<index>`.

**Request Body:**

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `id_prefix` | `string` | No | Parent document ID prefix (UUID v4 if omitted) |
| `title` | `string` | No | Title copied onto every chunk |
| `content` | `string` | **Yes** | Full text to split and index |
| `metadata` | `object` | No | Base metadata copied onto every chunk (enriched with `parent_id`, `chunk_index`, `chunk_total`) |
| `chunk_size` | `integer` | No | Target maximum characters per chunk (default: `400`, minimum `50`) |
| `chunk_overlap` | `integer` | No | Overlapping characters between consecutive chunks (default: `80`) |

**Response (`201 Created`):**
```json
{
  "parent_id": "handbook",
  "chunks_created": 3,
  "chunk_ids": [
    "handbook#chunk-0",
    "handbook#chunk-1",
    "handbook#chunk-2"
  ]
}
```

---

### `GET /documents`
Lists stored documents (without raw embeddings).

**Query Parameters:**
- `category` (optional): Filter by `metadata.category` (case-insensitive)
- `offset` (optional, default `0`)
- `limit` (optional, default `50`, max `500`)

**Response (`200 OK`):**
```json
{
  "total": 8,
  "offset": 0,
  "limit": 50,
  "documents": [ ... ]
}
```

---

### `GET /documents/{id}`
Retrieves a single document by ID.

**Query Parameters:**
- `include_embedding=true` — Includes the full `embedding` float array. Omit or set `false` for a compact summary.

---

### `PUT /documents/{id}`
Replaces an existing document at `{id}` (`200 OK`, `updated: true`) or creates it if it does not yet exist (`201 Created`, `updated: false`). Accepts the same JSON body as `POST /documents` (ignoring any `id` in the body in favor of the URL `{id}`) and automatically recomputes the document's embedding vector.

---

### `DELETE /documents/{id}`
Deletes a document by ID and persists the change.

**Response (`200 OK`):**
```json
{
  "deleted": true,
  "id": "policy-refund"
}
```

---

## Vector Search, Request Checking, Q&A & Chatbot Endpoints

### `POST /search`
Pure vector similarity search with optional metadata filters.

**Request Body:**

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `query` | `string` | Conditional | Natural-language search text (required if `embedding` is omitted) |
| `embedding` | `number[]` | Conditional | Pre-computed query vector of length `VECTOR_DIM` |
| `top_k` | `integer` | No | Max results to return (default: `5`, clamped `1..=100`) |
| `min_score` | `number` | No | Minimum cosine similarity (default: `DEFAULT_MIN_SCORE`, `0.12`) |
| `filter` | `object` | No | Metadata filter object |

**Response (`200 OK`):**
```json
{
  "query": "rust memory safety ownership",
  "total_searched": 2,
  "hits": [
    {
      "document": {
        "id": "eng-rust-ownership",
        "title": "Rust Ownership, Borrowing, and Memory Safety",
        "content": "...",
        "metadata": { "category": "engineering", "tags": ["rust", "memory-safety", "ownership", "borrowing"] },
        "dimensions": 384,
        "created_at": 1798576000,
        "updated_at": 1798576000
      },
      "score": 0.5621,
      "matched_terms": ["memory", "ownership", "rust", "safety"]
    }
  ]
}
```

---

### `POST /check`
Checks an incoming request against loaded policies, FAQs, or knowledge base items.

**Request Body:**

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `request` | `string` | **Yes** | Incoming prompt, user request, or ticket text |
| `threshold` | `number` | No | Score needed for `matched: true` (default: `CHECK_THRESHOLD`, `0.20`) |
| `top_k` | `integer` | No | Number of supporting matches to return (default: `3`, max `20`) |
| `filter` | `object` | No | Optional metadata scope (e.g. `{"category": "policy"}`) |

**Response (`200 OK`):**
```json
{
  "request": "Can a customer get a refund 20 days after buying?",
  "matched": true,
  "status": "matched",
  "confidence": "high",
  "recommendation": "Request matches loaded knowledge base entries. Safe to answer directly from these sources or serve a cached response.",
  "best_score": 0.4318,
  "threshold": 0.20,
  "matches": [
    {
      "document": { "id": "policy-refund", "title": "Customer Refund Policy", "..." : "..." },
      "score": 0.4318,
      "matched_terms": ["customer", "days", "refund"]
    }
  ]
}
```

---

### `POST /ask`
Answers a question grounded strictly in loaded documents, with citations and a ready-to-send `rag_prompt` for external LLMs.

**Request Body:**

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `question` | `string` | **Yes** | User's question |
| `top_k` | `integer` | No | Top documents to retrieve (default: `3`, max `10`) |
| `min_score` | `number` | No | Anti-hallucination cutoff (default: `DEFAULT_MIN_SCORE`, `0.12`) |
| `filter` | `object` | No | Optional metadata filter |
| `include_rag_prompt` | `boolean` | No | Include formatted `rag_prompt` string (default: `true`) |

**Response (`200 OK`):**
```json
{
  "question": "How much does the Pro plan cost?",
  "answer": "The Pro plan costs $29 per month per user when billed monthly, or $290 per year.",
  "grounded": true,
  "confidence": "high",
  "best_score": 0.4912,
  "sources": [
    {
      "id": "plan-pro",
      "title": "Pro Plan Pricing and Features",
      "score": 0.4912,
      "excerpt": "The Pro plan costs $29 per month per user when billed monthly, or $290 per year.",
      "metadata": { "category": "billing", "department": "sales", "tags": ["pricing", "pro", "sso", "sla"] }
    }
  ],
  "rag_prompt": "System: Answer the user's question using ONLY the provided knowledge base context. Cite source numbers like [Source 1]. If the context does not contain the answer, say so honestly.\n\nContext:\n[Source 1] Pro Plan Pricing and Features (id=plan-pro, score=0.491): The Pro plan costs $29 per month per user when billed monthly, or $290 per year.\n\nQuestion: How much does the Pro plan cost?\nAnswer:"
}
```

---

### `POST /chat`
Multi-turn chatbot endpoint with session memory and automatic follow-up query resolution.

**Request Body:**

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `message` | `string` | **Yes** | Latest user message |
| `session_id` | `string` | No | Omit on turn 1 to start a new session; pass the returned ID on subsequent turns |
| `history` | `ChatMessage[]` | No | Optional client-managed history (`[{"role": "user"|"assistant"|"system", "content": "..."}]`) |
| `top_k` | `integer` | No | Top documents to retrieve (default: `3`) |
| `min_score` | `number` | No | Minimum similarity score (default: `0.12`) |
| `filter` | `object` | No | Optional metadata filter |

**Response (`200 OK`):**
```json
{
  "session_id": "9f2a7b0e-...",
  "reply": "The Pro plan costs $29 per month per user when billed monthly, or $290 per year.",
  "grounded": true,
  "confidence": "high",
  "effective_query": "Tell me about the Pro plan. How much does it cost?",
  "sources": [ ... ],
  "history_length": 4
}
```

### `DELETE /chat/{session_id}`
Clears the server-side conversation history for `session_id`.

---

## Integration Example: Using `rustdemovectordb` with an External LLM (Python)

```python
import requests

DB = "http://127.0.0.1:3000"

def handle_user_message(user_text: str):
    # 1. Check whether the request hits a known policy first
    check = requests.post(f"{DB}/check", json={
        "request": user_text,
        "threshold": 0.25,
        "filter": {"category": "policy"},
    }).json()

    if check["matched"]:
        print("Matched policy:", check["matches"][0]["document"]["title"])

    # 2. Retrieve grounded answer + ready-to-send RAG prompt
    qa = requests.post(f"{DB}/ask", json={
        "question": user_text,
        "top_k": 3,
        "include_rag_prompt": True,
    }).json()

    if not qa["grounded"]:
        return qa["answer"]  # Safe anti-hallucination refusal

    # Option A: Return the fast zero-cost extractive answer directly
    # return qa["answer"]

    # Option B: Forward `qa["rag_prompt"]` to Gemini / OpenAI / Ollama for natural phrasing
    return {
        "fast_answer": qa["answer"],
        "sources": qa["sources"],
        "prompt_for_llm": qa["rag_prompt"],
    }
```
