# How `rustdemovectordb` Works

This guide explains every layer of `rustdemovectordb` — from the math behind vector search to how request checking, grounded Q&A, chatbot sessions, and crash-safe persistence work under the hood.

---

## 1. Why a Vector Database?

Traditional databases answer **exact** questions (`WHERE id = 42` or `WHERE title LIKE '%refund%'`). If a user asks *"Can I get my money back?"* and your document says *"Customers may request a full refund within 30 days"*, rigid keyword matching often misses or ranks poorly.

A **Vector Database** solves this by representing every piece of text as a fixed-length array of floating-point numbers (a **vector** or **embedding**), such as 768 floats:

```text
"Refund Policy..."  --->  [ 0.041, -0.118, 0.209, ..., 0.017 ]  (length = 768)
```

Texts about similar topics point in similar directions in this 768-dimensional space. Searching the database becomes a geometric problem: **find the stored vectors with the smallest angle to the query vector**.

---

## 2. System Architecture

```text
                        ┌──────────────────────────────────────────────┐
  Clients / Chatbots    │             Axum HTTP Server                 │
  curl / /ui / LLMs     │  /documents  /search  /check  /ask  /chat   │
         │              └──────────────────────┬───────────────────────┘
         │ HTTP + JSON                         │
         ▼                                     ▼
┌─────────────────┐            ┌───────────────────────────────────────┐
│  AppState       │            │  QA & Chatbot Engine (src/qa.rs)      │
│  Arc<RwLock<    │◄──────────►│  - check_request (policy/FAQ triage)  │
│   VectorStore>> │            │  - answer_question (extractive + RAG) │
│  Arc<RwLock<    │            │  - chat (session + follow-up expand)  │
│   Sessions>>    │            └───────────────────────────────────────┘
└────────┬────────┘
         │
         ▼
┌──────────────────────────────────────────────────────────────────────┐
│                   VectorStore Engine (src/store.rs)                  │
│                                                                      │
│  ┌────────────────┐    ┌─────────────────────┐    ┌───────────────┐  │
│  │ Text Chunker   │───►│ Embedder Trait      │───►│ BTreeMap      │  │
│  │ src/chunker.rs │    │ HashEmbedder (768d) │    │ id -> Document│  │
│  │ (overlap,UTF8) │    │ or external Vec<f32>│    │ + metadata    │  │
│  └────────────────┘    └─────────────────────┘    └───────┬───────┘  │
│                                                           │          │
│                                 ┌─────────────────────────▼────────┐ │
│                                 │ Atomic JSON Persistence          │ │
│                                 │ write *.tmp  ──►  fs::rename()   │ │
│                                 └──────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 3. Lifecycle of a Document (Write Path)

### Step A: Optional Overlapping Chunking (`src/chunker.rs`)

When you send a long document to `POST /documents/ingest`, embedding the whole document into a single vector would average all of its topics together, weakening search relevance for specific questions.

Instead, `chunk_text(text, chunk_size, chunk_overlap)` splits the text into focused chunks (default: 400 characters with 80 characters of overlap):

1. It indexes UTF-8 character boundaries via `str::char_indices()` so multi-byte characters (accented letters, CJK, emojis) are never sliced in half.
2. When deciding where to end each chunk, `find_natural_break()` looks in the second half of the window for:
   - a paragraph break (`\n\n`),
   - a sentence terminator (`. `, `! `, `? `, `\n`), or
   - a whitespace boundary.
3. The next chunk backs up by `chunk_overlap` characters so facts spanning a boundary appear intact in at least one chunk.
4. Each chunk is stored with ID `<parent_id>#chunk-<index>` and metadata keys `parent_id`, `chunk_index`, and `chunk_total`.

### Step B: Embedding Text into a Vector (`src/embedder.rs`)

Every document's `title` (if present) and `content` are combined and converted into a fixed-length `Vec<f32>` by any type implementing the `Embedder` trait:

```rust
pub trait Embedder: Send + Sync {
    fn dimensions(&self) -> usize;
    fn embed(&self, text: &str) -> Vec<f32>;
}
```

The default built-in implementation, **`HashEmbedder`**, works 100% offline with zero API keys or GPU dependencies:

1. **Tokenize & remove stop words** (`extract_keywords`): Lowercases the text, splits on non-alphanumeric characters, and drops high-frequency filler words (`the`, `is`, `how`, `what`, `can`, etc.) so content-bearing words dominate the vector. (If a query is *only* stop words, the raw tokens are kept so it doesn't vanish.)
2. **Extract 4 complementary feature families**:
   - **Exact tokens (`w:<token>`, weight `2.5`)**: Strongest match for exact vocabulary.
   - **Lightly stemmed tokens (`s:<stem>`, weight `2.0`)**: Always emitted for every token after stripping common English suffixes (`-ation`, `-ing`, `-ed`, `-es`, `-s`, etc.) so *"refund"*, *"refunds"*, and *"refunded"* all share `s:refund`.
   - **Character 4-grams (`c:<4gram>`, weight `0.45`)**: Emits sliding 4-character windows for words with 4+ characters (e.g. `authenticate` -> `auth`, `uthe`, `then`, ...). This gives subword similarity across morphological variants (*"authenticate"* vs *"authentication"*) and typos without creating false matches on short common substrings.
   - **Adjacent word bigrams (`b:<s0>_<s1>`, weight `1.8`)**: Captures multi-word concepts like `memory_safety`, `refund_policy`, or `pro_plan`.
3. **Sublinear TF weighting**: Each feature's weight is scaled by `1.0 + ln(count)`, preventing a document that repeats one word 30 times from drowning out its other concepts.
4. **2-slot sparse signed feature hashing (Johnson-Lindenstrauss / Weinberger trick)**:
   - Each feature projects `sign * weight / sqrt(2)` into two independent buckets (`0..dimensions`) chosen by deterministic seeded 64-bit **FNV-1a** hashes.
   - Matching features reinforce across both buckets (preserving the full inner product), while accidental hash collisions between unrelated words are cut in half and cancel out in expectation (`E[collision] = 0`).
5. **L2 Normalization**: The vector is divided by its Euclidean length `||v|| = sqrt(sum(x_i^2))` so every stored vector has length `1.0`.

#### Built-in `HashEmbedder` vs. External Neural Embeddings

| Aspect | Built-in `HashEmbedder` | External Neural Embeddings (OpenAI / Gemini / Ollama) |
| --- | --- | --- |
| Setup & cost | Zero setup, zero API keys, free, offline | Requires API key or local model server |
| Latency | Microseconds per text | 10–150 ms per request |
| Lexical & morphological recall | Very strong (exact terms, stems, bigrams, typos) | Very strong |
| Pure synonym / cross-lingual recall | Limited (e.g. `"car"` vs `"automobile"` share few n-grams) | Excellent (learned in neural latent space) |

**You get both!** To use external embeddings without changing any Rust code:
1. Start the server with the matching dimension (e.g. `VECTOR_DIM=1536 cargo run` or `VECTOR_DIM=768 cargo run`).
2. Pass the `"embedding": [...]` field in `POST /documents` and `POST /search`.
3. Or implement the `Embedder` trait directly in Rust (see Exercise 5 in `docs/RUST_DEVELOPER_GUIDE.md`).

### Step C: Atomic Disk Persistence (`src/store.rs`)

Whenever a document is inserted, batch-loaded, ingested, or deleted, `VectorStore::persist()`:
1. Serializes the store (schema version, dimensions, and `BTreeMap<String, Document>`) to pretty JSON.
2. Writes the full payload to `<db_path>.tmp`.
3. Calls `std::fs::rename("<db_path>.tmp", "<db_path>")`.

On POSIX filesystems (macOS/Linux), `rename` within the same directory is atomic. Even if power fails or the process is killed mid-write, the previous `vectordb.json` stays intact instead of being truncated half-way.

---

## 4. Similarity Search Math (Read Path)

When `POST /search` runs:

1. **Query vector**: Embeds `query` with the store's `Embedder`, or validates + L2-normalizes a caller-supplied `embedding`.
2. **Metadata pre-filtering**: Keeps only documents where every key-value pair in `filter` matches `doc.metadata`.
   - String values match case-insensitively (`"Policy"` matches `"policy"`).
   - If a stored metadata value is a JSON array (like `"tags": ["rust", "api"]`), a scalar filter `{"tags": "rust"}` matches when the array contains `"rust"`.
3. **Cosine similarity**: For each candidate document vector **B** and query vector **A**:

$$\text{cosine\_similarity}(\mathbf{A}, \mathbf{B}) = \frac{\mathbf{A} \cdot \mathbf{B}}{\|\mathbf{A}\| \, \|\mathbf{B}\|} = \frac{\sum_{i=1}^{d} A_i B_i}{\sqrt{\sum_{i=1}^{d} A_i^2} \sqrt{\sum_{i=1}^{d} B_i^2}}$$

Because stored vectors are L2-normalized (`||A|| = ||B|| = 1`), cosine similarity equals the dot product and lies in `[-1.0, 1.0]` (typically `[0.0, 1.0]` for text):
- `1.0` — identical direction
- `0.38+` — strong match (`high` confidence)
- `0.20–0.37` — solid relevant match (`medium` confidence)
- `0.12–0.19` — weak/partial match (`low` confidence)
- `< 0.12` — unrelated (`none`)
4. **Top-K ranking**: Results with `score >= min_score` are sorted descending using `f32::total_cmp` (with ID tie-breaking for determinism) and truncated to `top_k`.
5. **Explainability (`matched_terms`)**: Overlapping stemmed keywords between query and document are returned alongside the score so developers can immediately see *why* a document matched.

---

## 5. Checking Requests (`POST /check`)

In production LLM & chatbot systems, you often want to **inspect an incoming request before spending tokens on an LLM**:

- **Policy / guardrail check**: Does this user request touch a known policy (`filter: {"category": "policy"}`)?
- **Semantic cache / FAQ routing**: Do we already have a verified answer in our knowledge base?
- **Scope gating**: Is this request even related to what our assistant knows about?

`POST /check` searches the vector store and compares `best_score` against `threshold` (default `0.20`):

| Condition | `matched` | `status` | Meaning |
| --- | --- | --- | --- |
| `best_score >= threshold` | `true` | `"matched"` | Strong match — answer from KB or serve cached guidance |
| `best_score >= max(threshold * 0.65, 0.08)` | `false` | `"uncertain"` | Borderline match — inspect matches or pass context to an LLM |
| Otherwise | `false` | `"unmatched"` | Out of scope — load relevant docs or decline safely |

---

## 6. Grounded Q&A (`POST /ask`) & Anti-Hallucination

`POST /ask` implements a complete **Retrieval-Augmented Generation (RAG)** pipeline that works both standalone (no external LLM required) and as the retrieval front-end for an external LLM:

1. **Retrieve**: Fetches the top-K documents meeting `min_score` (default `0.12`).
2. **Anti-hallucination gate**: If zero documents exceed `min_score`, `/ask` immediately returns `grounded: false`, `confidence: "none"`, and an honest refusal message instead of guessing.
3. **Sentence-level extractive synthesis**:
   - Splits each retrieved document into individual sentences.
   - Scores every sentence by combining three signals:
     ```text
     sentence_score = 0.50 * cosine(question_vec, sentence_vec)
                    + 0.30 * keyword_stem_overlap(question, sentence)
                    + 0.20 * parent_document_score
                    + (0.05 bonus if sentence is from top-ranked doc)
     ```
   - Selects the top 1–3 distinct high-scoring sentences (dropping trailing sentences below 72% of the top sentence score) to produce a crisp, factual `answer`.
4. **Citations (`sources`)**: Attaches each retrieved document's ID, title, similarity score, best excerpt, and metadata.
5. **LLM-ready `rag_prompt`**: Formats a strict grounded prompt containing `[Source 1]`, `[Source 2]`, ... context blocks plus instructions telling a downstream LLM (Gemini, OpenAI, Claude, Ollama) to answer *only* from the provided sources.

---

## 7. Multi-Turn Chatbot (`POST /chat`)

Users in a chat interface naturally ask follow-up questions that omit the subject:

> **User:** *"Tell me about the Pro plan."*  
> **Bot:** *"The Pro plan costs $29 per month per user..."*  
> **User:** *"Does it include SSO?"*

If you embed *"Does it include SSO?"* in isolation, `"it"` has no meaning. `qa::resolve_followup_query()` detects short messages (`<= 3` content keywords) or follow-up cue words (`it`, `they`, `that`, `this`, `more`, `also`, etc.) and combines the message with the previous user turn to form an `effective_query`:

```text
"Tell me about the Pro plan. Does it include SSO?"
```

Session history is kept in memory per `session_id` (bounded to the 20 most recent messages so memory stays constant), and clients can also pass stateless `history` directly or delete a session with `DELETE /chat/{session_id}`.

---

## 8. Performance & How to Scale Beyond a Simple Server

`rustdemovectordb` intentionally uses an **exact brute-force linear scan** over all filtered documents. Why?

- **100% exact recall**: Every document is evaluated — zero approximation error.
- **Simple, auditable code**: Easy to understand, debug, and modify.
- **Surprisingly fast in Rust**: Computing a 768-dim dot product in `--release` mode auto-vectorizes with SIMD instructions on modern CPUs. Scanning 10,000 vectors takes only a few milliseconds.

### When & How to Upgrade for Millions of Vectors

Once you move past ~50,000–100,000 documents, consider these natural next steps:

1. **Approximate Nearest Neighbor (ANN) Index**: Add an **HNSW** (Hierarchical Navigable Small World) graph or **IVF** (Inverted File) index for sub-linear `O(log N)` lookup.
2. **Binary Persistence / Write-Ahead Log (WAL)**: Replace full-file JSON rewrites with a binary format (`bincode` / `rkyv` / SQLite / `mmap`) + append-only WAL so inserts don't rewrite the whole file.
3. **Scalar / Product Quantization**: Store `i8` (`int8`) quantized vectors instead of `f32` to cut RAM usage by 4×.
4. **Neural Embedder Backend**: Implement the `Embedder` trait backed by a local ONNX model (`ort` crate) or an HTTP client calling Gemini/OpenAI/Ollama embeddings.
