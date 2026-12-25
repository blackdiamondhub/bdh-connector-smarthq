"""tests/e2e/run_stack.sh -> run_stack_gate.sh (a copy beside it; the original is untouched). Changes only:
1. registry on 127.0.0.1:${GATE_REGISTRY_PORT:-5001} (builder.mi's :5000 belongs to another session);
2. the supervisor gets ${GATE_SUPERVISOR_ENV} (run_gates.sh: -e BDH_GATE_TEST_CA=1);
3. the hub gets a secrets key file (the vault holds the connector's password and token), made before installs;
4. every container and volume it creates is labelled org.blackdiamondhub.gate-run=$GATE_RUN_ID.
"""
import pathlib
import sys

d = pathlib.Path(sys.argv[1]) / "tests" / "e2e"
t = (d / "run_stack.sh").read_text()


def sub(old, new, count=1):
    global t
    assert t.count(old) == count, old
    t = t.replace(old, new)


sub("registry=localhost:5000\n", "registry=localhost:${GATE_REGISTRY_PORT:-5001}\n")
sub("-p 127.0.0.1:5000:5000 registry:2", "-p 127.0.0.1:${GATE_REGISTRY_PORT:-5001}:5000 registry:2")
sub("supervisor_env=() hub_env=(-e APP_PORTS=4)",
    "supervisor_env=(${GATE_SUPERVISOR_ENV:-}) hub_env=(-e APP_PORTS=4 -e BDH_SECRETS_KEY_FILE=/tmp/bdh-secrets.key)")
sub('echo "::group::install apps"\n',
    'echo "::group::gate: hub secrets key"\n'
    'docker exec bdh-e2e-hub /app/.venv/bin/python manage.py generate_secrets_key\n'
    'docker restart bdh-e2e-hub >/dev/null\n'
    'wait_for 180 hub hub_up\n'
    'echo "::endgroup::"\n\n'
    'echo "::group::install apps"\n')
sub("python3 tests/e2e/catalog.py", "python3 tests/e2e/catalog_gate.py", count=2)
# 4. run ownership (reviewer item 5): every container and volume the stack script creates carries the run's
#    label, so run_gates.sh removes only what this run made.
RUN_LABEL = "--label org.blackdiamondhub.gate-run=${GATE_RUN_ID:?GATE_RUN_ID}"
for name in ("bdh-e2e-registry", "bdh-e2e-db", "bdh-e2e-supervisor", "bdh-e2e-hub"):
    sub(f"docker run -d --name {name} ", f"docker run -d --name {name} {RUN_LABEL} ")
for vol in ("bdh-e2e-socket", "bdh-e2e-state"):
    sub(f"docker volume create {vol} >", f"docker volume create {RUN_LABEL} {vol} >")
(d / "run_stack_gate.sh").write_text(t)
# The e2e catalog writer sorts versions with int(); a beta ("0.1.0b1") breaks it. Gate copy uses PEP 440 order.
c = (d / "catalog.py").read_text()
k = 'key=lambda v: tuple(int(p) for p in v["version"].split("."))'
assert c.count(k) == 1, "catalog.py sort key changed"
GATE_KEY = r'''
def _gate_key(s):
    import re
    a, b, c, beta = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:b(\d+))?", s).groups()
    return (int(a), int(b), int(c), 1 if beta is None else 0, int(beta or 0))


'''
c = c.replace(k, 'key=lambda v: _gate_key(v["version"])')
assert c.count("\nNAMES = ") == 1
c = c.replace("\nNAMES = ", "\n" + GATE_KEY + "NAMES = ", 1)
(d / "catalog_gate.py").write_text(c)
print("wrote", d / "run_stack_gate.sh")
