"""
Download and prepare NSL-KDD dataset.
Run: python data/prepare_dataset.py
"""
import os
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))

SOURCES = {
    "KDDTrain+.txt": "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTrain%2B.txt",
    "KDDTest+.txt":  "https://raw.githubusercontent.com/jmnwong/NSL-KDD-Dataset/master/KDDTest%2B.txt",
}

def download():
    for fname, url in SOURCES.items():
        dest = os.path.join(BASE, fname)
        if os.path.exists(dest):
            print(f"✓ {fname} already exists.")
            continue
        print(f"Downloading {fname} ...")
        try:
            urllib.request.urlretrieve(url, dest)
            print(f"  Saved → {dest}")
        except Exception as e:
            print(f"  Failed: {e}")
            print(f"  Manual download: {url}")

    print("\nDone. Train with:")
    print("  python main.py --mode train --train-file data/KDDTrain+.txt --test-file data/KDDTest+.txt")


if __name__ == "__main__":
    download()
