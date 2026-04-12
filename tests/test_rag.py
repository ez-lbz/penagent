import tempfile
import unittest
from pathlib import Path

from penagent.rag.build_index import build_index
from penagent.rag.chunking import chunk_document
from penagent.rag.rag_client import HybridRagClient


class RagTests(unittest.TestCase):
    def test_markdown_chunking_keeps_code_block(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            doc = root / "guide.md"
            doc.write_text(
                "# SQL Injection\n\nTry payload.\n\n```sql\n' OR '1'='1\n```\n",
                encoding="utf-8",
            )

            chunks = chunk_document(doc, root=root)

            self.assertGreaterEqual(len(chunks), 2)
            self.assertTrue(any(chunk.chunk_type == "code" for chunk in chunks))
            self.assertTrue(any("OR '1'='1" in chunk.text for chunk in chunks))

    def test_build_and_load_index_then_retrieve(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            knowledge_dir = root / "knowledge_base"
            index_dir = root / "index"
            knowledge_dir.mkdir(parents=True)
            (knowledge_dir / "xss.md").write_text(
                "# XSS Injection\n\nUse payload <script>alert(1)</script> for probe.",
                encoding="utf-8",
            )
            (knowledge_dir / "sqli.md").write_text(
                "# SQL Injection\n\nUse id parameter fuzzing and union select checks.",
                encoding="utf-8",
            )

            manifest = build_index(knowledge_dir=knowledge_dir, index_dir=index_dir)
            self.assertGreater(manifest["chunk_count"], 0)

            client = HybridRagClient(index_dir=index_dir)
            loaded = client.load()
            self.assertTrue(loaded)

            hits = client.retrieve("xss payload alert script", top_k=2)
            self.assertTrue(hits)
            self.assertIn("xss.md", hits[0].source)


if __name__ == "__main__":
    unittest.main()
