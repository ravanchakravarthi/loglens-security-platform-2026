
from pathlib import Path

from .database import initialize_database, get_stats
from .detector import analyze_log


PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLE_FILE = PROJECT_ROOT / "data" / "sample_logs.txt"


def load_sample_data():
    initialize_database()

    stats = get_stats()

    # Avoid inserting the same sample data repeatedly
    if stats["total_logs"] > 0:
        print("Sample data already exists.")
        return

    if not SAMPLE_FILE.exists():
        print("Sample log file not found:", SAMPLE_FILE)
        return

    with SAMPLE_FILE.open("r", encoding="utf-8") as file:
        for line in file:
            log = line.strip()

            if log:
                result = analyze_log(log)
                print("Processed:", log)
                print("Threats:", result["threats_detected"])

    print("\nSample security data loaded successfully!")


if __name__ == "__main__":
    load_sample_data()
