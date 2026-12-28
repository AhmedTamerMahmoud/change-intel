import os
import pickle
import subprocess
import yaml
from yaml import load

# ruleid: sg-twin-py-yaml-unsafe
a = yaml.load(blob)
# ruleid: sg-twin-py-yaml-unsafe
b = yaml.load(blob, Loader=yaml.FullLoader)
# ruleid: sg-twin-py-yaml-unsafe
c = load(blob)
# ruleid: sg-twin-py-yaml-unsafe
d = yaml.unsafe_load(blob)
# ok: sg-twin-py-yaml-unsafe
e = yaml.load(blob, Loader=yaml.SafeLoader)
# ok: sg-twin-py-yaml-unsafe
f = yaml.safe_load(blob)
# ok: sg-twin-py-yaml-unsafe
g = yaml.load(
    blob,
    Loader=yaml.SafeLoader,
)
text = "yaml.load(x) in a string is not code"

# ruleid: sg-twin-py-pickle
h = pickle.loads(blob)
# ok: sg-twin-py-pickle
i = pickle.dumps(obj)

# ruleid: sg-twin-py-shell-true
subprocess.run(cmd, shell=True)
# ok: sg-twin-py-shell-true
subprocess.run(["ls", "-l"])

# ruleid: sg-twin-py-os-system
os.system(cmd)
# ruleid: sg-twin-py-os-system
os.popen(cmd)
# ok: sg-twin-py-os-system
os.path.join(a, b)

# ruleid: sg-twin-py-eval
eval(expr)
# ruleid: sg-twin-py-eval
exec(code)
# ok: sg-twin-py-eval
eval("1 + 1")
# ok: sg-twin-py-eval
ast.literal_eval(expr)
