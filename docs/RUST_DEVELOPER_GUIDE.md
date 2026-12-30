# New Rust Developer Guide

Welcome to Rust! If you are coming from Python, TypeScript/JavaScript, Go, Java, or C#, this guide walks you through **every major Rust concept using the real files in `rustdemovectordb`** — no abstract toy examples, just the code running this server.

---

## 1. Essential Cargo Commands & Project Scripts

To get started in one step, this repository includes ready-to-use helper scripts in `scripts/`:

- `./scripts/setup.sh` — Checks `rustc`/`cargo`, ensures `rustfmt` and `clippy` are installed, fetches crates, and runs `cargo check`.
- `./scripts/build.sh` — Compiles the debug binary (or pass `--release` and `--docs`).
- `./scripts/test.sh` — Runs formatting checks, Clippy lints, unit tests, integration tests, doc-tests, rustdoc generation, and shell syntax validation (pass `--quick` for just `cargo test`).
- `./scripts/run.sh --seed` — Launches the HTTP server preloaded with `examples/sample_knowledge.json`.

Under the hood, those scripts wrap `cargo`, Rust's all-in-one build tool, dependency manager, test runner, and doc generator (think `npm` + `pip` + `pytest` + `webpack` rolled into one):

| Command | What it does |
| --- | --- |
| `cargo check` | Type-checks and borrow-checks your code **without** generating binaries (super fast feedback loop!) |
| `cargo run` | Compiles in debug mode and starts the server (`src/main.rs`) |
| `cargo run --release` | Compiles with full LLVM optimizations (often 10×–50× faster for vector math!) |
| `cargo test` | Runs unit tests (`src/*.rs`), doc-tests (inside `///` comments), and integration tests (`tests/*.rs`) |
| `cargo clippy --all-targets` | Runs Rust's official linter to catch subtle bugs and non-idiomatic patterns |
| `cargo fmt` | Auto-formats every `.rs` file to the official Rust style |
| `cargo doc --no-deps --open` | Generates browsable HTML API docs from `///` comments and opens them in your browser |

### `Cargo.toml` vs. `Cargo.lock`

- **`Cargo.toml`** declares *your* project name, Rust edition (`2024`), direct dependencies (`axum`, `tokio`, `serde`, ...), and test-only `[dev-dependencies]`.
- **`Cargo.lock`** records the *exact* resolved versions of every direct and transitive crate so builds are 100% reproducible across machines. Commit `Cargo.lock` for binary servers like this one.

---

## 2. Recommended Reading Order for This Codebase

This repo uses a classic Rust layout: a **library crate (`src/lib.rs`)** paired with a thin **binary crate (`src/main.rs`)**. Putting logic in `src/lib.rs` allows integration tests in `tests/` (and other Rust programs) to import `rustdemovectordb::*` cleanly.

Read the files in this order — each builds gently on the previous one:

1. **`src/config.rs`** (~100 lines) — Simple structs, `Default`, and reading environment variables.
2. **`src/error.rs`** (~75 lines) — Custom `enum` errors, `match`, `Display`, and turning errors into JSON HTTP responses.
3. **`src/models.rs`** — Data structures and `#[derive(Serialize, Deserialize)]` with `serde`.
4. **`src/chunker.rs`** — UTF-8 string slicing (`char_indices`), iterators, and edge-case safety.
5. **`src/embedder.rs`** — Defining a `trait`, implementing it on a struct, pure slice math (`&[f32]`), and runnable doc-tests.
6. **`src/store.rs`** — Mutating state (`&mut self`), `BTreeMap`, `Option`/`Result` combinators, and atomic file I/O.
7. **`src/qa.rs`** — Composing functions, closures, sorting floats with `total_cmp`, and session maps.
8. **`src/api.rs`** — Async Axum handlers, extractors (`State`, `Json`, `Path`, `Query`), and `Arc<RwLock<T>>`.
9. **`src/main.rs`** — `#[tokio::main]`, structured logging with `tracing`, and graceful shutdown with `tokio::select!`.
10. **`tests/api_integration.rs`** — Testing an Axum app in memory without opening network ports.

---

## 3. Core Rust Concepts Explained Through This Codebase

### A. Ownership & Borrowing (`String` vs `&str`, `&T` vs `&mut T`)

Rust has **no garbage collector**. Instead, the compiler tracks who *owns* every piece of memory at compile time:

- **One owner at a time**: When you pass an owned value (`String`, `Vec<f32>`, `UpsertDocumentRequest`) to a function, ownership *moves* into that function.
- **Borrowing (`&T` and `&mut T`)**: When a function only needs to *read* data, pass an immutable reference (`&str`, `&[f32]`, `&VectorStore`). When it needs to *modify* data in place, pass a mutable reference (`&mut [f32]`, `&mut VectorStore`).
- **The golden rule**: At any moment, you may have **either** many immutable references (`&T`) **or** exactly one mutable reference (`&mut T`) — never both at once. This eliminates data races and use-after-free bugs at compile time.

**See it in action:**
- `src/embedder.rs`: `pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32` borrows slices `&[f32]` instead of taking `Vec<f32>`. That way it works on vectors *and* fixed arrays `[1.0, 0.0, 0.0]` with zero copying!
- `src/embedder.rs`: `pub fn normalize(v: &mut [f32])` mutates the vector in place without allocating a second vector.
- `src/store.rs`: `search(&self, ...)` takes `&self` (read-only), whereas `upsert(&mut self, ...)` takes `&mut self` (exclusive write access).

---

### B. No `null`, No Exceptions: `Option<T>`, `Result<T, E>`, and `?`

Rust replaces `null` and `try/catch` exceptions with two ordinary enums:

```rust
enum Option<T> { Some(T), None }
enum Result<T, E> { Ok(T), Err(E) }
```

The compiler **forces** you to handle the `None` and `Err` cases before using the inner value.

**The `?` operator** is syntactic sugar for *"if this is `Err(e)`, return `Err(e)` from the current function immediately; otherwise unwrap the `Ok(val)`"*.

Look at `src/store.rs`:

```rust
pub fn upsert(&mut self, req: UpsertDocumentRequest) -> Result<(Document, bool), AppError> {
    let (doc, updated) = self.upsert_without_persist(req)?;
    self.persist()?;
    Ok((doc, updated))
}
```

And look at `src/api.rs`: because `AppError` implements Axum's `IntoResponse` trait (`src/error.rs`), any handler returning `Result<Json<T>, AppError>` can simply use `?` — if `store.upsert(payload)?` returns `AppError::DimensionMismatch`, Axum automatically sends HTTP `400` with our JSON error body!

---

### C. Enums & Exhaustive Pattern Matching

Rust enums are algebraic data types (tagged unions): each variant can carry different fields! Look at `src/error.rs`:

```rust
pub enum AppError {
    BadRequest(String),
    NotFound(String),
    DimensionMismatch { expected: usize, actual: usize },
    Storage(String),
}
```

When you `match` on `AppError` in `into_response`, the Rust compiler checks that **every variant is handled**. If you later add `AppError::Unauthorized`, your project will refuse to compile until you decide what HTTP status code it should return.

---

### D. Traits & Derive Macros

A **trait** is like an interface (Go/Java/TypeScript) on steroids.

1. **Derive macros** (`#[derive(Debug, Clone, Serialize, Deserialize)]` in `src/models.rs`): Ask the compiler to generate boilerplate trait implementations at compile time.
2. **Conversions (`From`)**: Implementing `From<&Document> for DocumentSummary` in `src/models.rs` lets us write `DocumentSummary::from(doc)` (or `.map(DocumentSummary::from)` inside iterators).
3. **Polymorphism (`dyn Trait`)**: In `src/embedder.rs`, we define `pub trait Embedder: Send + Sync`. Then `VectorStore` stores `embedder: Arc<dyn Embedder>`. That means `VectorStore` doesn't care *which* embedder implementation you give it — `HashEmbedder`, a mock embedder in tests, or a neural embedder calling OpenAI/Ollama!

---

### E. Async Rust & Shared State (`Arc<RwLock<T>>`)

In `src/main.rs`, `#[tokio::main]` boots the Tokio async runtime so our server can handle thousands of concurrent HTTP connections on a small pool of OS threads.

Because Axum runs every incoming request concurrently in its own async task, handlers cannot hold a plain `&mut VectorStore`. Instead, `src/api.rs` wraps shared state in **`Arc<RwLock<T>>`**:

- **`Arc<T>` (Atomically Reference Counted)**: Allows many HTTP handlers to share ownership of the same `VectorStore` across threads. Cloning an `Arc` only increments an integer counter — it does *not* clone the database!
- **`tokio::sync::RwLock<T>` (Async Reader-Writer Lock)**:
  - Calling `state.store.read().await` allows **many readers** (`/search`, `/check`, `/ask`, `/health`) to run in parallel at the same time.
  - Calling `state.store.write().await` waits for active readers to finish and grants **exclusive write access** (`/documents`, `DELETE /documents/{id}`).
  - The lock automatically unlocks the instant the guard variable (`store`) goes out of scope (RAII) — you can never forget to unlock it!

> **Deadlock prevention rule (see `stats_handler` and `chat_handler` in `src/api.rs`)**: Whenever two locks (`store` and `sessions`) are both held at the same time, always acquire them in the **exact same order** (`store` first, then `sessions`).

---

### F. Two Classic Rust Gotchas Handled in This Repo

1. **Sorting `f32` floats (`src/store.rs`, `src/qa.rs`)**:
   In Rust, `f32` implements `PartialOrd` rather than `Ord` because IEEE-754 `NaN` is not equal to anything (not even itself). So `hits.sort()` won't compile on floats! Instead, we use Rust's built-in `b.score.total_cmp(&a.score)` which defines a fast, panic-free total ordering.
2. **UTF-8 String Indexing (`src/chunker.rs`)**:
   In Rust, `&str` is always guaranteed valid UTF-8, and characters can be 1 to 4 bytes wide (for example, `🦀` is 4 bytes). Indexing `text[0..10]` panics if byte 10 falls in the middle of a multi-byte character. `src/chunker.rs` solves this cleanly by collecting valid byte positions with `trimmed.char_indices()`.

---

### G. Three Layers of Testing in Rust

Run `cargo test` and notice Cargo executes **three distinct test suites** automatically:

1. **Unit tests** (`#[cfg(test)] mod tests { ... }` at the bottom of `embedder.rs`, `chunker.rs`, `store.rs`, `qa.rs`): Compiled only during `cargo test`, with access to private helper functions.
2. **Integration tests** (`tests/api_integration.rs`): Treated as an external caller using only our public API. We feed HTTP requests straight into `build_router(state).oneshot(req)` — fast, deterministic, zero flaky ports!
3. **Doc-tests** (the ` ``` ` code blocks inside `///` comments in `src/embedder.rs` and `src/chunker.rs`): Rust compiles and runs the examples in your documentation so docs never silently rot!

---

## 4. Common Compiler Errors (Quick Cheat Sheet)

| Compiler Error | What Happened | How to Fix It |
| --- | --- | --- |
| `borrow of moved value: x` | You passed an owned `String` or `Vec` into a function and then tried to use it again. | Pass `&x` (borrow) instead, or explicitly call `x.clone()` if you truly need two copies. |
| `cannot borrow x as mutable, as it is not declared as mutable` | Variables are immutable by default in Rust. | Change `let x = ...;` to `let mut x = ...;`. |
| `expected &str, found String` | Function wants a borrowed string slice, not an owned `String`. | Pass `&my_string` (Rust auto-derefs `&String` to `&str`). |
| `cannot use ? in a function that returns ()` | `?` can only propagate errors inside a function returning `Result` or `Option`. | Return `Result<T, AppError>` from the function (or handle the error with `match`). |
| `future cannot be sent between threads safely` | A non-`Send` value (or a `std::sync::MutexGuard`) is held across an `.await`. | Use `tokio::sync::RwLock` (like `AppState` does) or drop sync guards before `.await`. |

---

## 5. Hands-On Starter Exercises

Want to cement your Rust skills? Try implementing these 5 progressive features right in this repository (and write a test for each!):

1. **Beginner — Add `DELETE /documents` (Clear All)**:
   - Add a `pub fn clear(&mut self) -> Result<usize, AppError>` method to `VectorStore` in `src/store.rs` that clears `self.documents`, persists, and returns how many documents were deleted.
   - Wire it up in `src/api.rs` and verify with a test in `tests/api_integration.rs`.
2. **Beginner — Add Dot-Product & Euclidean Distance Metric Option**:
   - Add a `Metric` enum (`Cosine`, `Euclidean`) to `src/models.rs` with `#[serde(rename_all = "lowercase")]`.
   - Add a `euclidean_distance(a: &[f32], b: &[f32]) -> f32` function with a doc-test in `src/embedder.rs` and allow `POST /search` to choose the metric.
3. **Intermediate — Add Document Update Endpoint (`PATCH /documents/{id}`)**:
   - Allow updating only `title` or `metadata` without resending `content`, re-embedding only when `title` or `content` changes.
4. **Intermediate — Add BM25 / Hybrid Score Field**:
   - In `src/store.rs`, track document frequency (`df`) for every token and blend cosine vector similarity (`0.7`) with IDF-weighted lexical overlap (`0.3`) behind a `hybrid: Option<bool>` flag on `SearchRequest`.
5. **Advanced — Implement an External Neural `Embedder`**:
   - Add the `reqwest` crate to `Cargo.toml` and build an `OllamaEmbedder` (or `OpenAiEmbedder`) that implements the `Embedder` trait (or an async variant) so `rustdemovectordb` can generate true neural semantic embeddings automatically!
