import csv
import requests

DATASET = "backend/data/processed/url_phish_experiment.csv"
API = "http://127.0.0.1:8001/api/scan"

count = 0

with open(DATASET, newline="", encoding="utf-8") as file:
    for row in csv.DictReader(file):
        if row["label"] != "1":
            continue

        try:
            response = requests.post(
                API,
                json={"url": row["url"]},
                timeout=10
            )
            result = response.json()
            score = result.get("ml", {}).get("score")

            if score is not None and 0.39 <= score < 0.50:
                print("\nFOUND A BORDERLINE SAMPLE")
                print("URL:", row["url"])
                print("ML score:", score)
                print("Verdict:", result.get("label"))
                break

            count += 1
            if count % 10 == 0:
                print("Checked:", count)

        except Exception as error:
            print("Error:", error)