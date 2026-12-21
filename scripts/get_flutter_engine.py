#!/usr/bin/env python3

"""
Get Flutter Engine Hash
"""

import re
import sys

from requests import RequestException, get

PRINTABLE_RUN = re.compile(rb"[\x20-\x7e\t\n\r\x0b\x0c]{40,}")
ENGINE_HASH = re.compile(rb"[a-f\d]{40}")
EXCLUDED_HASHES = {
    "0000000000000000000000000000000000000000",
    "6666666666666660666666666666666666666666",
    "a2a2a2a2a2a2aa4a2aa4a2aa4a2aa4a2aa4a2a2a",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "3333333333333333333333333333333333333333",
}


def usage():
    print("[-] Usage: python {} [libflutter.so]".format(sys.argv[0]))
    sys.exit(1)


def is_hash_valid(string_hash: str) -> bool:
    for repo in ("flutter/flutter", "flutter/engine"):
        try:
            resp = get(f"https://github.com/{repo}/commit/{string_hash}", timeout=15)
            if resp.status_code == 200:
                return True
        except RequestException:
            continue
    return False


def extract_candidates(file_name: str):
    seen = set()
    candidates = []
    with open(file_name, "rb") as f:
        data = f.read()
    for run in PRINTABLE_RUN.finditer(data):
        for m in ENGINE_HASH.finditer(run.group()):
            h = m.group().decode("ascii")
            if h not in EXCLUDED_HASHES and h not in seen:
                seen.add(h)
                candidates.append(h)
    return candidates


def main():
    if len(sys.argv) != 2:
        usage()
    for _hash in extract_candidates(sys.argv[1]):
        if is_hash_valid(_hash):
            print(_hash)


if __name__ == "__main__":
    main()
