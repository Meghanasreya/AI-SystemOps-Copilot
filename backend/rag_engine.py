"""Retrieval-Augmented Generation (RAG) engine using LangChain, FAISS, and local embeddings."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from langchain_community.vectorstores import FAISS
from langchain_core.documents import Document
from langchain_core.embeddings import Embeddings
from langchain_text_splitters import RecursiveCharacterTextSplitter

from utils.config import Settings, get_settings


class RAGEngine:
    """Indexes local Markdown technical docs into FAISS and retrieves relevant chunks."""

    def __init__(
        self,
        settings: Settings | None = None,
        embeddings: Embeddings | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._embeddings = embeddings
        self._vectorstore: FAISS | None = None
        self._chunk_count: int = 0

    def _get_embeddings(self) -> Embeddings:
        if self._embeddings is None:
            from langchain_huggingface import HuggingFaceEmbeddings

            try:
                # Prefer local HF cache first to avoid slow Hub network checks on every startup
                self._embeddings = HuggingFaceEmbeddings(
                    model_name=self.settings.embedding_model_name,
                    model_kwargs={"device": "cpu", "local_files_only": True},
                    encode_kwargs={"normalize_embeddings": True},
                )
            except Exception:
                self._embeddings = HuggingFaceEmbeddings(
                    model_name=self.settings.embedding_model_name,
                    model_kwargs={"device": "cpu"},
                    encode_kwargs={"normalize_embeddings": True},
                )
        return self._embeddings

    def load_knowledge_documents(self) -> list[Document]:
        """Read all Markdown documents from the knowledge_base directory."""
        kb_dir: Path = self.settings.knowledge_base_dir
        if not kb_dir.exists():
            raise FileNotFoundError(f"Knowledge base directory not found: {kb_dir}")

        docs: list[Document] = []
        for md_path in sorted(kb_dir.glob("*.md")):
            text = md_path.read_text(encoding="utf-8", errors="replace").strip()
            if not text:
                continue
            first_heading = md_path.stem.replace("_", " ").title()
            for line in text.splitlines():
                if line.startswith("# "):
                    first_heading = line[2:].strip()
                    break
            docs.append(
                Document(
                    page_content=text,
                    metadata={
                        "source": md_path.name,
                        "title": first_heading,
                        "path": str(md_path),
                    },
                )
            )
        return docs

    def build_index(self, persist: bool = True) -> int:
        """Split knowledge base documents, build FAISS index, and optionally persist to disk."""
        raw_docs = self.load_knowledge_documents()
        if not raw_docs:
            raise ValueError("No Markdown documents found in knowledge_base directory.")

        splitter = RecursiveCharacterTextSplitter(
            chunk_size=self.settings.rag_chunk_size,
            chunk_overlap=self.settings.rag_chunk_overlap,
            separators=["\n## ", "\n### ", "\n\n", "\n", " "],
        )
        chunks = splitter.split_documents(raw_docs)
        embeddings = self._get_embeddings()
        self._vectorstore = FAISS.from_documents(chunks, embeddings)
        self._chunk_count = len(chunks)

        if persist:
            index_dir = self.settings.faiss_index_dir
            index_dir.mkdir(parents=True, exist_ok=True)
            self._vectorstore.save_local(str(index_dir))

        return self._chunk_count

    def ensure_index_loaded(self) -> FAISS:
        """Load persisted FAISS index if available, otherwise build it."""
        if self._vectorstore is not None:
            return self._vectorstore

        index_dir = self.settings.faiss_index_dir
        faiss_file = index_dir / "index.faiss"
        if faiss_file.exists():
            try:
                self._vectorstore = FAISS.load_local(
                    str(index_dir),
                    self._get_embeddings(),
                    allow_dangerous_deserialization=True,
                )
                self._chunk_count = len(self._vectorstore.index_to_docstore_id)
                return self._vectorstore
            except Exception:
                # Rebuild cleanly if index is incompatible or corrupted
                pass

        self.build_index(persist=True)
        assert self._vectorstore is not None
        return self._vectorstore

    def retrieve(self, query: str, top_k: int | None = None) -> dict[str, Any]:
        """Retrieve relevant knowledge base chunks and assess evidence sufficiency."""
        if not query or not query.strip():
            raise ValueError("Search query cannot be empty.")

        k = top_k or self.settings.rag_top_k
        store = self.ensure_index_loaded()
        results = store.similarity_search_with_score(query.strip(), k=k)

        retrieved_docs: list[dict[str, Any]] = []
        for doc, distance in results:
            # FAISS L2 distance (lower = more similar; normalized embeddings range 0..2)
            similarity = max(0.0, round(1.0 - (float(distance) / 2.0), 4))
            retrieved_docs.append(
                {
                    "source": doc.metadata.get("source", "unknown"),
                    "title": doc.metadata.get("title", "Technical Document"),
                    "content": doc.page_content,
                    "distance": round(float(distance), 4),
                    "similarity_score": similarity,
                }
            )

        best_score = max((d["similarity_score"] for d in retrieved_docs), default=0.0)
        sufficient_evidence = bool(retrieved_docs) and best_score >= 0.25

        return {
            "query": query.strip(),
            "sufficient_evidence": sufficient_evidence,
            "best_similarity_score": best_score,
            "documents": retrieved_docs,
        }

    def list_documents(self) -> list[dict[str, Any]]:
        """List available knowledge base Markdown documents for display in UI."""
        docs = self.load_knowledge_documents()
        return [
            {
                "filename": d.metadata["source"],
                "title": d.metadata["title"],
                "char_count": len(d.page_content),
                "preview": d.page_content[:350] + ("..." if len(d.page_content) > 350 else ""),
                "content": d.page_content,
            }
            for d in docs
        ]
