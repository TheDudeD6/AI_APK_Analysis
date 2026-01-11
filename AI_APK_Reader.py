#!/usr/bin/env python3
import os
import requests
import json
import time
from itertools import cycle

API_KEYS = [
    "ADD KEY",
    "ADD KEY",
    "ADD KEY",
    "ADD KEY",
    "ADD KEY"
]

key_cycle = cycle(API_KEYS)

BASE_DIR = "REDACTED_BASE_DIR"

OUTPUT_FILE = "full_ai_data.txt"

def write_output(text):
    with open(OUTPUT_FILE, "a", encoding="utf-8") as f:
        f.write(text + "\n")

def call_gemini_text(prompt, max_retries=5):
    payload = {
        "contents": [
            {"parts": [{"text": prompt}]}
        ]
    }

    resp = None

    for attempt in range(1, max_retries + 1):
        api_key = next(key_cycle)
        API_URL = (
            f"https://generativelanguage.googleapis.com/"
            f"v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
        )

        try:
            response = requests.post(
                API_URL,
                json=payload,
                timeout=(5, 30)
            )

            if response.status_code >= 400:
                time.sleep(10)
                continue

            resp = response.json()

            if "candidates" not in resp:
                time.sleep(10)
                continue

            return resp["candidates"][0]["content"]["parts"][0]["text"]

        except Exception:
            time.sleep(10)

    return json.dumps(resp, indent=2) if resp else "Failed after retries."

def call_gemini(filename, content):
    prompt = f'''
You are a static analysis and reverse-engineering assistant.

File: {filename}

Perform a deep technical analysis with *strong emphasis on plugin systems*.

### REQUIRED OUTPUT:

1. **High-technical explanation** of the file’s behavior.

2. **PLUGIN CAPABILITY DETECTION (MANDATORY)**:
   - Does this file act as a plugin?
   - Does it dynamically load plugins?
   - Does it use reflection or classloaders?
   - Does it expose extension points or capabilities?
   - Does it register callbacks, handlers, or services?
   - Could it be part of a malicious plugin execution system?

3. **Execution mapping**:
   - What calls this file.
   - What this file calls.
   - How control flow moves through it.
   - Whether plugins can hijack execution.

4. **Vulnerability analysis**:
   - Unrestricted plugin loading
   - Reflection misuse
   - Dangerous class loading
   - Code execution or escalation paths

5. **Security impact**:
   - Hidden execution paths
   - Persistence mechanisms
   - Payload loading behavior
   - Malicious modular behavior

6. **Interactions with other files**.

Content begins:

{content}
'''
    return call_gemini_text(prompt)

def read_file_safely(path):
    if os.path.getsize(path) > 1024 * 1024 * 3:
        return None

    try:
        with open(path, "r", errors="ignore") as f:
            return f.read()
    except:
        return None

def main():
    open(OUTPUT_FILE, "w").close()

    file_count = 0

    for root, dirs, files in os.walk(BASE_DIR):
        for fn in files:
            file_count += 1
            full = os.path.join(root, fn)

            write_output(f"\n=== Analyzing {fn} ===\n")

            content = read_file_safely(full)
            if content is None:
                write_output("[skip due to size or read error]\n")
                write_output("\n------------------\n")
                continue

            attempt = 0
            while True:
                attempt += 1

                analysis = call_gemini(fn, content)

                if analysis and "Failed after retries" not in analysis:
                    break

                if attempt >= 5:
                    write_output(f"[FATAL] Failed after 5 attempts: {fn}\n")
                    break

                write_output(f"[retry] Attempt {attempt} — Waiting 10 seconds...\n")
                time.sleep(10)

            write_output(analysis)
            write_output("\n------------------\n")

            if file_count % 50 == 0:
                print(f"[status] {file_count} files analyzed...")

    print("\n[status] Analysis complete.\n")

if __name__ == "__main__":
    main()
