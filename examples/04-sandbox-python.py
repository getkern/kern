"""Run an agent's code from Python with kern-sandbox (pip install kern-sandbox).

    python3 04-sandbox-python.py
"""
import kern_sandbox as kern

# One call, one fresh box: no network, read-only root, memory and time capped from outside.
r = kern.run_code("print(sum(range(100)))")
print("one-off:", r.stdout.strip(), "| fault:", r.fault)

# A sandbox you keep open shares /workspace between calls: give it a file, get one back.
with kern.Sandbox() as sb:
    sb.write_file("in.csv", "city,temp\nRome,24\nOslo,9\n")
    sb.run_code(
        "import csv\n"
        "rows = list(csv.DictReader(open('in.csv')))\n"
        "open('out.txt', 'w').write(max(rows, key=lambda r: int(r['temp']))['city'])\n"
    )
    print("file back:", sb.read_file("out.txt").decode())

# The result says who stopped the run: your timeout, the memory cap, or the code itself.
print("timeout:", kern.run_code("while True: pass", timeout_s=3).fault.type)
print("memory: ", kern.run_code("b = bytearray(400 << 20)", memory_mb=128).fault.type)
print("no net: ", kern.run_code("import urllib.request as u; u.urlopen('https://example.com', timeout=3)").exit_code)

# One host opened, and nothing else.
r = kern.run_code(
    "import urllib.request as u; print(u.urlopen('https://pypi.org', timeout=10).status)",
    egress_allow=["pypi.org"],
)
print("egress_allow pypi.org:", r.stdout.strip())
