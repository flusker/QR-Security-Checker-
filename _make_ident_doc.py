from pathlib import Path
from docx import Document

source = Path("ident_materials_source.txt")
text = source.read_text(encoding="utf-8")

out = Path("Identifying_Materials_clean.docx")
if out.exists():
    out.unlink()

doc = Document()

for line in text.splitlines():
    if not line.strip():
        doc.add_paragraph("")
        continue
    if line.startswith("# "):
        doc.add_heading(line[2:].strip(), level=1)
        continue
    if line.startswith("## "):
        doc.add_heading(line[3:].strip(), level=2)
        continue
    if line.startswith("- "):
        doc.add_paragraph(line[2:].strip(), style="List Bullet")
        continue
    doc.add_paragraph(line)

doc.save(out)
print(str(out))
