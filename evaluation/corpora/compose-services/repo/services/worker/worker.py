"""worker: scheduled job runner -- only starts under the 'jobs' compose
profile, and even then at zero replicas (it is not deployed by default)."""
import os
import time

API_URL = os.environ.get("API_URL", "http://api:8000")


def main() -> None:
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
