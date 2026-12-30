"""Drives the CLI on a real terminal: a wrong sudo password, then the right one."""
import os, pty, select, sys, time

pid, fd = pty.fork()
if pid == 0:
    os.execvp("node", ["node", "bin/wasihacked.mjs", *sys.argv[1:]])
answers, out, end, seen = ["wrong-one", "lab-password"], b"", time.time() + 45, 0
while time.time() < end:
    if not select.select([fd], [], [], 1)[0]:
        continue
    try:
        chunk = os.read(fd, 65536)
    except OSError:
        break
    if not chunk:
        break
    out += chunk
    if answers and out.count(b"without it): ") > seen:
        seen += 1
        os.write(fd, answers.pop(0).encode() + b"\r")
code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
text = out.decode("utf8", "replace")
print(text)
if "lab-password" in text or "wrong-one" in text:
    print("PASSWORD SHOWN")
sys.exit(code)
