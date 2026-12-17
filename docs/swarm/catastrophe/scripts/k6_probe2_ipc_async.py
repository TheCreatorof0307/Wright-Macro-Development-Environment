import sys, os, subprocess, json
sys.path.insert(0, '/home/kira0/wright-sde/docs/swarm/catastrophe/scripts')
from k6_common import KernelSandbox
sb = KernelSandbox('ipcasync').start()
ws = os.path.join(sb.base, 'ws'); os.makedirs(os.path.join(ws,'src'), exist_ok=True)
for i in range(1500):
    with open(os.path.join(ws,'src',f'm{i:04d}.py'),'w') as f: f.write(f"def f{i}(x):\n    return x+{i}\n")
print("SANDBOX", sb.base)
try:
    env = dict(os.environ)
    env.update({"HOME": sb.home, "XDG_RUNTIME_DIR": sb.run, "QT_QPA_PLATFORM": "offscreen", "LANG":"C.UTF-8"})
    p = subprocess.run(["/tmp/opencode/k6_ipc_async", sb.sock, ws], env=env, cwd=sb.base, capture_output=True, text=True, timeout=40)
    print("RC", p.returncode)
    print("STDERR")
    print(p.stderr)
finally:
    sb.stop()
