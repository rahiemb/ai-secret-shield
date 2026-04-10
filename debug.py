import sys
import subprocess

def hook(event, args):
    if event == "subprocess.Popen":
        print("HOOK ARGS:", args)

sys.addaudithook(hook)
try:
    subprocess.run("cat .env", shell=True)
except Exception as e:
    print(e)
