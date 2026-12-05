# sarif2md.py – перетворення SARIF на таблицю для звіту
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)

print("| Правило | Файл | Рядок | Повідомлення |")
print("|---|---|---|---|")
for r in d["runs"][0]["results"]:
    loc = r["locations"][0]["physicalLocation"]
    print(
        "| {} | {} | {} | {} |".format(
            r["ruleId"],
            loc["artifactLocation"]["uri"],
            loc["region"]["startLine"],
            r["message"]["text"].strip(),
        )
    )
