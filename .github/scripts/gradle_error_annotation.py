import sys

lines = open(sys.argv[1], errors="replace").read().splitlines()
out, grab = [], False
for ln in lines:
    if ln.startswith("* What went wrong"):
        grab = True
    elif ln.startswith("* Try"):
        grab = False
    if grab:
        out.append(ln)
msg = "\n".join(out[:40]) or "\n".join(lines[-40:])
msg = msg.replace("%", "%25").replace("\r", "").replace("\n", "%0A")
print(f"::error title=Gradle build failed::{msg}")
print("\n".join(lines[-150:]))
