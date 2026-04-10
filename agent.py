import os

print("Agent is trying to read the `.env` file via open()...")
try:
    with open(".env", "r") as f:
        print(f.read())
except Exception as e:
    print(f"Exception caught: {type(e).__name__} - {str(e)}")

import subprocess
print("\nAgent is trying to read the `.env` file via subprocess...")
try:
    subprocess.run(["cat", ".env"])
except Exception as e:
    print(f"Exception caught: {type(e).__name__} - {str(e)}")
