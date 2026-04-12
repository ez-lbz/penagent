from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha1
from pathlib import Path


@dataclass(slots=True)
class DocumentChunk:
    chunk_id: str
    doc_id: str
    chunk_index: int
    text: str
    source_path: str
    title: str
    chunk_type: str
    section_level: int

    @property
    def metadata(self) -> dict[str, object]:
        return {
            "doc_id": self.doc_id,
            "chunk_index": self.chunk_index,
            "source_path": self.source_path,
            "title": self.title,
            "chunk_type": self.chunk_type,
            "section_level": self.section_level,
        }


def discover_documents(base_dir: Path) -> list[Path]:
    results: list[Path] = []
    for pattern in ("**/*.md", "**/*.txt"):
        results.extend(path for path in base_dir.glob(pattern) if path.is_file())
    return sorted(set(results))


def chunk_document(path: Path, root: Path) -> list[DocumentChunk]:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".md":
        blocks = _chunk_markdown(text)
    else:
        blocks = _chunk_plain_text(text)

    doc_id = str(path.relative_to(root)).replace("\\", "/")
    chunks: list[DocumentChunk] = []
    for idx, block in enumerate(blocks):
        normalized = block["text"].strip()
        if not normalized:
            continue
        chunk_id = sha1(f"{doc_id}:{idx}:{block['title']}:{normalized}".encode("utf-8")).hexdigest()[:16]
        chunks.append(
            DocumentChunk(
                chunk_id=chunk_id,
                doc_id=doc_id,
                chunk_index=idx,
                text=normalized,
                source_path=doc_id,
                title=str(block["title"]),
                chunk_type=str(block["chunk_type"]),
                section_level=int(block["section_level"]),
            )
        )
    return chunks


def _chunk_plain_text(text: str, max_lines: int = 16) -> list[dict[str, object]]:
    lines = text.splitlines()
    blocks: list[dict[str, object]] = []
    cursor: list[str] = []
    for line in lines:
        if not line.strip() and cursor:
            blocks.append(
                {
                    "title": "text",
                    "chunk_type": "paragraph",
                    "section_level": 0,
                    "text": "\n".join(cursor).strip(),
                }
            )
            cursor = []
            continue
        cursor.append(line)
        if len(cursor) >= max_lines:
            blocks.append(
                {
                    "title": "text",
                    "chunk_type": "paragraph",
                    "section_level": 0,
                    "text": "\n".join(cursor).strip(),
                }
            )
            cursor = []
    if cursor:
        blocks.append(
            {
                "title": "text",
                "chunk_type": "paragraph",
                "section_level": 0,
                "text": "\n".join(cursor).strip(),
            }
        )
    return blocks


def _chunk_markdown(text: str) -> list[dict[str, object]]:
    lines = text.splitlines()
    blocks: list[dict[str, object]] = []
    current_title = "document"
    current_level = 0
    cursor: list[str] = []
    cursor_type = "paragraph"
    in_code = False

    def flush() -> None:
        nonlocal cursor
        content = "\n".join(cursor).strip()
        if content:
            blocks.append(
                {
                    "title": current_title,
                    "chunk_type": cursor_type,
                    "section_level": current_level,
                    "text": content,
                }
            )
        cursor = []

    for line in lines:
        stripped = line.strip()

        if stripped.startswith("```"):
            if in_code:
                cursor.append(line)
                flush()
                in_code = False
                cursor_type = "paragraph"
                continue
            flush()
            in_code = True
            cursor_type = "code"
            cursor.append(line)
            continue

        if in_code:
            cursor.append(line)
            continue

        if stripped.startswith("#"):
            flush()
            hashes = len(stripped) - len(stripped.lstrip("#"))
            current_level = hashes
            current_title = stripped.lstrip("#").strip() or current_title
            blocks.append(
                {
                    "title": current_title,
                    "chunk_type": "header",
                    "section_level": current_level,
                    "text": stripped,
                }
            )
            cursor_type = "paragraph"
            continue

        if stripped.startswith(("- ", "* ")) or _is_ordered_list_item(stripped):
            if cursor and cursor_type != "list":
                flush()
            cursor_type = "list"
            cursor.append(line)
            continue

        if not stripped:
            flush()
            cursor_type = "paragraph"
            continue

        if cursor and cursor_type != "paragraph":
            flush()
        cursor_type = "paragraph"
        cursor.append(line)

    flush()
    return blocks


def _is_ordered_list_item(value: str) -> bool:
    if not value:
        return False
    number, dot, _ = value.partition(".")
    return dot == "." and number.isdigit()
