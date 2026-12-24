from pathlib import Path

path = Path("src/securepdf/security.py")
source = path.read_text(encoding="utf-8")

# Add archive limits.
anchor = "MAX_IMAGE_PIXELS = 40_000_000\n"
constants = """
# Office ZIP archive safety limits.
MAX_OFFICE_ZIP_ENTRIES = 1000
MAX_OFFICE_UNCOMPRESSED_BYTES = 100 * 1024 * 1024
MAX_OFFICE_ENTRY_BYTES = 50 * 1024 * 1024
MAX_OFFICE_COMPRESSION_RATIO = 100
"""

if source.count(anchor) != 1:
    raise SystemExit("STOP: Could not uniquely locate security constants.")

if "MAX_OFFICE_ZIP_ENTRIES" in source:
    raise SystemExit("STOP: ZIP protection constants already exist. Inspect manually.")

start_marker = '    if ext in {".docx", ".xlsx"}:\n'
end_marker = '    if ext == ".txt":\n'

if source.count(start_marker) != 1 or source.count(end_marker) != 1:
    raise SystemExit("STOP: Could not uniquely locate Office validation section.")

start = source.index(start_marker)
end = source.index(end_marker, start)

new_block = r'''    if ext in {".docx", ".xlsx"}:
        if not raw.startswith(b"PK\x03\x04"):
            raise FileValidationError(f"Invalid Office archive signature for {ext}.")

        try:
            with zipfile.ZipFile(BytesIO(raw)) as zf:
                entries = zf.infolist()

                if len(entries) > MAX_OFFICE_ZIP_ENTRIES:
                    raise FileValidationError("Office archive contains too many entries.")

                names = set()
                total_uncompressed = 0

                for entry in entries:
                    name = entry.filename
                    normalized_name = name.replace("\\", "/")
                    parts = normalized_name.split("/")

                    if (
                        not name
                        or "\x00" in name
                        or normalized_name.startswith("/")
                        or any(part == ".." for part in parts)
                        or (parts and ":" in parts[0])
                    ):
                        raise FileValidationError("Unsafe path in Office archive.")

                    # Reject symbolic links and encrypted entries.
                    unix_mode = (entry.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        raise FileValidationError(
                            "Symbolic links are not allowed in Office archives."
                        )

                    if entry.flag_bits & 0x1:
                        raise FileValidationError(
                            "Encrypted Office archive entries are not supported."
                        )

                    if entry.file_size > MAX_OFFICE_ENTRY_BYTES:
                        raise FileValidationError(
                            "Office archive entry exceeds the 50 MB limit."
                        )

                    total_uncompressed += entry.file_size
                    if total_uncompressed > MAX_OFFICE_UNCOMPRESSED_BYTES:
                        raise FileValidationError(
                            "Office archive exceeds the 100 MB expanded-size limit."
                        )

                    if entry.file_size and entry.compress_size == 0:
                        raise FileValidationError(
                            "Invalid Office archive compression metadata."
                        )

                    if entry.compress_size > 0:
                        ratio = entry.file_size / entry.compress_size
                        if ratio > MAX_OFFICE_COMPRESSION_RATIO:
                            raise FileValidationError(
                                "Office archive compression ratio exceeds 100:1."
                            )

                    names.add(name)

                if "[Content_Types].xml" not in names:
                    raise FileValidationError(
                        f"Missing [Content_Types].xml in {ext} archive."
                    )

                required_prefix = "word/" if ext == ".docx" else "xl/"
                if not any(n.startswith(required_prefix) for n in names):
                    raise FileValidationError(
                        f"Archive structure does not match {ext} format."
                    )

        except zipfile.BadZipFile as exc:
            raise FileValidationError(f"Corrupted {ext} archive.") from exc
        except (OSError, EOFError, RuntimeError) as exc:
            raise FileValidationError(
                f"Unable to validate {ext} archive."
            ) from exc

        return ext

'''

updated = (
    source[:source.index(anchor) + len(anchor)]
    + constants
    + source[source.index(anchor) + len(anchor):start]
    + new_block
    + source[end:]
)

path.write_text(updated, encoding="utf-8")
print("ZIP protection patch applied successfully.")
