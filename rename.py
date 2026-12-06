import os
from pathlib import Path

# The old and new names
OLD_NAME = "qshield"
NEW_NAME = "krynthis"
OLD_TITLE = "QShield"
NEW_TITLE = "Krynthis"

print(f"Renaming {OLD_NAME} to {NEW_NAME}...")

# 1. Rename the folder src/qshield_inspector -> src/krynthis
old_folder = Path("src") / f"{OLD_NAME}_inspector"
new_folder = Path("src") / NEW_NAME

if old_folder.exists():
    old_folder.rename(new_folder)
    print(f"Renamed folder: {old_folder} -> {new_folder}")
else:
    print(f"Folder {old_folder} not found (maybe already renamed).")

# 2. Update all text inside the .py files
for root, dirs, files in os.walk("src"):
    for file in files:
        if file.endswith(".py") or file == ".gitignore" or file == "README.md":
            filepath = Path(root) / file
            try:
                content = filepath.read_text(encoding="utf-8")
                
                # Replace lowercase (imports)
                content = content.replace(f"{OLD_NAME}_inspector", NEW_NAME)
                # Replace Title case (display text)
                content = content.replace(OLD_TITLE, NEW_TITLE)
                # Replace lowercase CLI text
                content = content.replace(OLD_NAME, NEW_NAME)
                
                filepath.write_text(content, encoding="utf-8")
                print(f"Updated: {filepath}")
            except Exception as e:
                print(f"Error reading {filepath}: {e}")

print("Renaming complete! Please check your files.")