from pathlib import Path

path = Path("src/securepdf/office_redaction.py")
source = path.read_text(encoding="utf-8")

start = source.index("def _xlsx_text_and_segments(")
end = source.index("\ndef redact_xlsx(", start)

section = source[start:end]
old = r'    full_text = "\\n".join(lines)'
new = r'    full_text = "\n".join(lines)'

if old not in section:
    print("Current XLSX line:")
    for line in section.splitlines():
        if "full_text =" in line:
            print(repr(line))
    raise SystemExit("Exact XLSX line not found. No change made.")

section = section.replace(old, new, 1)
source = source[:start] + section + source[end:]

path.write_text(source, encoding="utf-8")
print("XLSX newline mapping corrected.")