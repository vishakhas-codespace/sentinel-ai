import tempfile
import unittest
from pathlib import Path

from sentinel.core.cache import ResponseCache


class ResponseCacheTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "cache.json"

    def tearDown(self):
        self.tmp.cleanup()

    def test_miss_then_hit(self):
        cache = ResponseCache(self.path)
        self.assertIsNone(cache.get("m", "sys", "hello"))
        cache.set("m", "sys", "hello", "hi there")
        self.assertEqual(cache.get("m", "sys", "hello"), "hi there")

    def test_survives_reload(self):
        ResponseCache(self.path).set("m", "sys", "hello", "hi there")
        self.assertEqual(ResponseCache(self.path).get("m", "sys", "hello"), "hi there")

    def test_different_model_is_a_different_entry(self):
        cache = ResponseCache(self.path)
        cache.set("model-a", "sys", "hello", "A")
        self.assertIsNone(cache.get("model-b", "sys", "hello"))

    def test_different_system_prompt_is_a_different_entry(self):
        cache = ResponseCache(self.path)
        cache.set("m", "sys-1", "hello", "A")
        self.assertIsNone(cache.get("m", "sys-2", "hello"))

    def test_corrupt_cache_file_is_ignored(self):
        self.path.write_text("{not json", encoding="utf-8")
        cache = ResponseCache(self.path)
        self.assertEqual(len(cache), 0)
        cache.set("m", "s", "p", "r")   # still usable
        self.assertEqual(cache.get("m", "s", "p"), "r")

    def test_missing_parent_folder_is_created(self):
        nested = Path(self.tmp.name) / "a" / "b" / "cache.json"
        ResponseCache(nested).set("m", "s", "p", "r")
        self.assertTrue(nested.exists())


if __name__ == "__main__":
    unittest.main()
