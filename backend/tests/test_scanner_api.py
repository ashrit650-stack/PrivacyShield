import asyncio
import hashlib
import os
import unittest
from unittest.mock import patch

from fastapi import HTTPException

os.environ["APP_ENV"] = "test"
os.environ["JWT_SECRET_KEY"] = hashlib.sha256(
    b"PrivacyShield isolated scanner-test JWT signing key"
).hexdigest()

import app


class MemoryUpload:
    def __init__(self, filename: str, content: bytes) -> None:
        self.filename = filename
        self.content = content
        self.closed = False

    async def read(self, size: int = -1) -> bytes:
        return self.content if size < 0 else self.content[:size]

    async def close(self) -> None:
        self.closed = True


class FileScanEndpointTests(unittest.TestCase):
    def test_text_scan_accepts_safe_filename_metadata_and_enforces_utf8_byte_limit(self) -> None:
        raw_secret = "SyntheticApiSecret_123456"
        request = app.TextScanRequest(
            content=f'api_key = "{raw_secret}"',
            file_name=r"..\config\app.ts",
        )
        settings = {"strict_masking": True, "auto_save_history": False}

        with patch.object(app, "get_settings", return_value=settings), patch.object(
            app, "_save_scan_if_enabled"
        ), patch.object(app, "_consume_scan_quota"):
            result = app.scan_text(request, {"id": "test-user"})

        self.assertEqual(result["file_name"], "app.ts")
        self.assertEqual(result["findings"][0]["file_name"], "app.ts")
        self.assertNotIn(raw_secret, repr(result))

        oversized_request = app.TextScanRequest(content="é" * 600_000)
        with self.assertRaises(HTTPException) as size_error:
            app.scan_text(oversized_request, {"id": "test-user"})
        self.assertEqual(size_error.exception.status_code, 413)

    def test_scans_supported_file_and_returns_only_safe_finding_metadata(self) -> None:
        raw_secret = "ARealisticSyntheticCredential_123"
        upload = MemoryUpload(r"..\private\source.py", f'api_key = "{raw_secret}"'.encode())
        settings = {"strict_masking": True, "auto_save_history": False}

        with patch.object(app, "get_settings", return_value=settings), patch.object(
            app, "_save_scan_if_enabled"
        ), patch.object(app, "_consume_scan_quota"):
            result = asyncio.run(app.scan_file({"id": "test-user"}, upload))

        self.assertEqual(result["file_name"], "source.py")
        self.assertEqual(result["findings"][0]["file_name"], "source.py")
        self.assertNotIn(raw_secret, repr(result))
        self.assertTrue(upload.closed)

    def test_rejects_unsupported_and_oversized_files_and_closes_upload(self) -> None:
        unsupported = MemoryUpload("archive.zip", b"not scanned")
        with self.assertRaises(HTTPException) as unsupported_error:
            asyncio.run(app.scan_file({"id": "test-user"}, unsupported))
        self.assertEqual(unsupported_error.exception.status_code, 415)
        self.assertTrue(unsupported.closed)

        oversized = MemoryUpload("large.txt", b"a" * (app.MAX_SCAN_BYTES + 1))
        with self.assertRaises(HTTPException) as size_error:
            asyncio.run(app.scan_file({"id": "test-user"}, oversized))
        self.assertEqual(size_error.exception.status_code, 413)
        self.assertTrue(oversized.closed)


if __name__ == "__main__":
    unittest.main()
