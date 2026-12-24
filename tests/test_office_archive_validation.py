from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from securepdf.security import FileValidationError, validate_file_content


def make_office_archive(extension=".docx", extra_entries=None):
    """Build a minimal Office-like ZIP archive for validation tests."""
    buffer = BytesIO()

    prefix = "word/" if extension == ".docx" else "xl/"

    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr(
            "[Content_Types].xml",
            "<Types><Default Extension='xml'/></Types>"
        )
        archive.writestr(
            prefix + ("document.xml" if extension == ".docx" else "workbook.xml"),
            "<root>Normal Office document</root>"
        )

        if extra_entries:
            for name, content in extra_entries:
                archive.writestr(name, content)

    return buffer.getvalue()


def test_valid_docx_archive_is_accepted():
    raw = make_office_archive(".docx")
    assert validate_file_content("test.docx", raw, 15 * 1024 * 1024) == ".docx"


def test_valid_xlsx_archive_is_accepted():
    raw = make_office_archive(".xlsx")
    assert validate_file_content("test.xlsx", raw, 15 * 1024 * 1024) == ".xlsx"


def test_excessive_zip_entry_count_is_rejected():
    entries = [(f"word/extra_{i}.xml", "<x/>") for i in range(1000)]
    raw = make_office_archive(".docx", entries)

    with pytest.raises(FileValidationError, match="too many entries"):
        validate_file_content("test.docx", raw, 15 * 1024 * 1024)


def test_high_compression_ratio_is_rejected():
    entries = [("word/large.xml", "A" * (2 * 1024 * 1024))]
    raw = make_office_archive(".docx", entries)

    with pytest.raises(FileValidationError, match="compression ratio"):
        validate_file_content("test.docx", raw, 15 * 1024 * 1024)


def test_parent_directory_path_is_rejected():
    entries = [("../outside.xml", "unsafe")]
    raw = make_office_archive(".docx", entries)

    with pytest.raises(FileValidationError, match="Unsafe path"):
        validate_file_content("test.docx", raw, 15 * 1024 * 1024)


def test_absolute_archive_path_is_rejected():
    entries = [("/outside.xml", "unsafe")]
    raw = make_office_archive(".docx", entries)

    with pytest.raises(FileValidationError, match="Unsafe path"):
        validate_file_content("test.docx", raw, 15 * 1024 * 1024)

def test_individual_entry_size_limit_is_rejected():
    # 51 MB expanded content, compressed to a small archive.
    entries = [("word/large.xml", "A" * (51 * 1024 * 1024))]
    raw = make_office_archive(".docx", entries)

    with pytest.raises(FileValidationError, match="50 MB limit"):
        validate_file_content("test.docx", raw, 15 * 1024 * 1024)


def test_total_expanded_size_limit_is_rejected():
    from random import Random

    entries = []

    for index in range(3):
        rng = Random(index + 100)
        content = bytearray(40 * 1024 * 1024)
        random_data = rng.randbytes(2 * 1024 * 1024)
        content[::20] = random_data
        entries.append((f"word/part{index + 1}.xml", bytes(content)))

    raw = make_office_archive(".docx", entries)

    assert len(raw) < 15 * 1024 * 1024

    with pytest.raises(
        FileValidationError,
        match="100 MB expanded-size limit"
    ):
        validate_file_content("test.docx", raw, 15 * 1024 * 1024)

def test_symbolic_link_entry_is_rejected():
    from io import BytesIO
    from stat import S_IFLNK
    from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

    buffer = BytesIO()

    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<root/>")

        link = ZipInfo("word/external_link")
        link.create_system = 3
        link.external_attr = (S_IFLNK | 0o777) << 16
        archive.writestr(link, "outside_target")

    with pytest.raises(FileValidationError):
        validate_file_content(
            "test.docx",
            buffer.getvalue(),
            15 * 1024 * 1024
        )

def test_encrypted_zip_entry_is_rejected():
    from io import BytesIO
    from zipfile import ZIP_DEFLATED, ZipFile
    import struct

    buffer = BytesIO()

    with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<root/>")

    raw = bytearray(buffer.getvalue())

    # Set the encrypted flag in local file headers.
    position = 0
    while True:
        position = raw.find(b"PK\x03\x04", position)
        if position == -1:
            break

        flags = struct.unpack_from("<H", raw, position + 6)[0]
        struct.pack_into("<H", raw, position + 6, flags | 0x01)
        position += 4

    # Set the encrypted flag in central directory headers.
    position = 0
    while True:
        position = raw.find(b"PK\x01\x02", position)
        if position == -1:
            break

        flags = struct.unpack_from("<H", raw, position + 8)[0]
        struct.pack_into("<H", raw, position + 8, flags | 0x01)
        position += 4

    with pytest.raises(FileValidationError):
        validate_file_content(
            "test.docx",
            bytes(raw),
            15 * 1024 * 1024
        )
