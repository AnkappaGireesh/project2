
from pathlib import Path
from securepdf.api import detect_faces

image_path = Path("face.png")

result = detect_faces(image_path.read_bytes())

print("Face detection result:")
print(result)
