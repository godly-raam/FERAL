//! Methodology store: markdown checklists are chunked, embedded and kept in
//! SQLite. Retrieval returns a fixed top-k slice, so the prompt context stays
//! bounded no matter how large the uploaded file is.

use std::path::Path;

use chrono::Utc;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};

use harness_core::HarnessError;

use crate::embed::{cosine, Embedder, HashingEmbedder};

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS methodology_chunks (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        source     TEXT NOT NULL,
        heading    TEXT NOT NULL,
        text       TEXT NOT NULL,
        embedding  BLOB NOT NULL,
        dim        INTEGER NOT NULL,
        created_at TEXT NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS idx_methodology_source ON methodology_chunks (source)",
];

const MAX_CHUNK_CHARS: usize = 800;

#[derive(Debug, Clone, PartialEq)]
pub struct RetrievedChunk {
    pub source: String,
    pub heading: String,
    pub text: String,
    pub score: f32,
}

#[derive(Clone)]
pub struct MethodologyStore {
    pool: SqlitePool,
    embedder: HashingEmbedder,
}

impl MethodologyStore {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, HarnessError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        Self::from_pool(pool).await
    }

    pub async fn in_memory() -> Result<Self, HarnessError> {
        let options = SqliteConnectOptions::new().in_memory(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await?;
        Self::from_pool(pool).await
    }

    async fn from_pool(pool: SqlitePool) -> Result<Self, HarnessError> {
        for statement in SCHEMA {
            sqlx::query(statement).execute(&pool).await?;
        }
        Ok(Self {
            pool,
            embedder: HashingEmbedder::default(),
        })
    }

    /// Replace all chunks for a source with a fresh ingest of `markdown`.
    pub async fn ingest(&self, source: &str, markdown: &str) -> Result<usize, HarnessError> {
        sqlx::query("DELETE FROM methodology_chunks WHERE source = ?")
            .bind(source)
            .execute(&self.pool)
            .await?;

        let chunks = chunk_markdown(markdown);
        let mut inserted = 0usize;
        for (heading, text) in chunks {
            let vector = self.embedder.embed(&format!("{heading} {text}"));
            let bytes = vector
                .iter()
                .flat_map(|value| value.to_le_bytes())
                .collect::<Vec<u8>>();
            sqlx::query(
                "INSERT INTO methodology_chunks (source, heading, text, embedding, dim, created_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(source)
            .bind(&heading)
            .bind(&text)
            .bind(bytes)
            .bind(vector.len() as i64)
            .bind(Utc::now().to_rfc3339())
            .execute(&self.pool)
            .await?;
            inserted += 1;
        }
        Ok(inserted)
    }

    /// Top-k chunks by cosine similarity. The query itself is never stored.
    pub async fn retrieve(
        &self,
        query: &str,
        top_k: usize,
    ) -> Result<Vec<RetrievedChunk>, HarnessError> {
        if top_k == 0 {
            return Ok(Vec::new());
        }
        let query_vector = self.embedder.embed(query);

        let rows = sqlx::query("SELECT source, heading, text, embedding FROM methodology_chunks")
            .fetch_all(&self.pool)
            .await?;

        let mut scored = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: Vec<u8> = row.try_get("embedding")?;
            if bytes.len() % 4 != 0 {
                tracing::warn!("skipping corrupt methodology embedding");
                continue;
            }
            let vector: Vec<f32> = bytes
                .chunks_exact(4)
                .map(|chunk| f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
                .collect();
            if vector.len() != query_vector.len() {
                continue;
            }
            scored.push(RetrievedChunk {
                source: row.try_get("source")?,
                heading: row.try_get("heading")?,
                text: row.try_get("text")?,
                score: cosine(&query_vector, &vector),
            });
        }

        scored.sort_by(|a, b| b.score.total_cmp(&a.score));
        scored.truncate(top_k);
        Ok(scored)
    }

    /// Bounded prompt slice: at most `top_k` chunks and `max_chars` characters
    /// total, regardless of how much methodology was ingested.
    pub async fn context(
        &self,
        query: &str,
        top_k: usize,
        max_chars: usize,
    ) -> Result<String, HarnessError> {
        let mut context = String::new();
        for chunk in self.retrieve(query, top_k).await? {
            let block = format!("[{} / {}]\n{}\n\n", chunk.source, chunk.heading, chunk.text);
            if context.len() + block.len() > max_chars {
                let remaining = max_chars.saturating_sub(context.len());
                context.extend(block.chars().take(remaining));
                break;
            }
            context.push_str(&block);
        }
        Ok(context)
    }

    pub async fn chunk_count(&self) -> Result<i64, HarnessError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM methodology_chunks")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }
}

/// Split markdown into `(heading, body)` chunks on headings, with a size cap.
fn chunk_markdown(markdown: &str) -> Vec<(String, String)> {
    let mut chunks = Vec::new();
    let mut heading = String::from("(intro)");
    let mut body = String::new();

    let flush = |heading: &str, body: &mut String, chunks: &mut Vec<(String, String)>| {
        let text = body.trim();
        if !text.is_empty() {
            chunks.push((heading.to_string(), text.to_string()));
        }
        body.clear();
    };

    for line in markdown.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            flush(&heading, &mut body, &mut chunks);
            heading = trimmed.trim_start_matches('#').trim().to_string();
            continue;
        }
        body.push_str(line);
        body.push('\n');
        if body.len() >= MAX_CHUNK_CHARS {
            flush(&heading, &mut body, &mut chunks);
        }
    }
    flush(&heading, &mut body, &mut chunks);
    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECKLIST: &str = "# IDOR checklist\n\n## Object identifiers\n- Replace numeric ids with sequential neighbours\n- Try UUID guessing against object endpoints\n\n## Access control\n- Replay another user's basket id with your own session\n";

    #[tokio::test]
    async fn ingests_and_retrieves_the_relevant_chunk() {
        let store = MethodologyStore::in_memory().await.expect("store");
        let chunks = store.ingest("idor.md", CHECKLIST).await.expect("ingest");
        assert!(chunks >= 2);

        let hits = store
            .retrieve("how do I test object ids for idor", 2)
            .await
            .expect("retrieve");
        assert!(!hits.is_empty());
        assert!(hits[0].text.to_lowercase().contains("id"));
    }

    #[tokio::test]
    async fn context_stays_bounded_as_the_file_grows() {
        let store = MethodologyStore::in_memory().await.expect("store");
        let small = "# Small\n- one idor technique\n";
        store.ingest("small.md", small).await.expect("small");

        let small_context = store.context("idor", 2, 200).await.expect("context");

        let mut large = String::from("# Large\n");
        for index in 0..500 {
            large.push_str(&format!("- technique {index} about object ids and idor\n"));
        }
        store.ingest("large.md", &large).await.expect("large");

        let large_context = store.context("idor", 2, 200).await.expect("context");
        assert!(small_context.len() <= 200);
        assert!(large_context.len() <= 200);
    }

    #[test]
    fn chunks_split_on_headings() {
        let chunks = chunk_markdown(CHECKLIST);
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].0, "Object identifiers");
        assert!(chunks[0].1.contains("sequential"));
        assert_eq!(chunks[1].0, "Access control");
    }
}
