"""Make the local-only gate-test supervisor source from a clean bdh-supervisor checkout (lead's Q2 conditions).

- templates.py: app_container() gets one overlay, applied only when plan.app_id == "smarthq" AND the
  supervisor's own environment has BDH_GATE_TEST_CA=1 (set only by run_gates.sh): env SSL_CERT_FILE and a
  read-only volume mount of the fake GE's CA at /gate-ca. Nothing else changes.
- templates_upstream.py: the untouched original, kept in the image so specdiff.py can render the real template
  for the same plan and diff it against the overlay and the running container.
The image built from this is tagged bdh-supervisor:gate-test-<sha> on builder.mi and never pushed.
"""
import pathlib
import shutil
import sys

root = pathlib.Path(sys.argv[1]) / "supervisor" / "bdh_supervisor"
src = root / "templates.py"
shutil.copyfile(src, root / "templates_upstream.py")
text = src.read_text()
old = '''def app_container(cfg, plan, dns_isolated=False):
    return isolate_dns(_app_container(cfg, plan), plan, dns_isolated)
'''
new = '''def app_container(cfg, plan, dns_isolated=False):
    return _gate_test_ca(plan, isolate_dns(_app_container(cfg, plan), plan, dns_isolated))


GATE_TEST_CA_VOLUME = "bdh-gate-test-ca"


def _gate_test_ca(plan, spec):
    """GATE-TEST IMAGE ONLY (never published): the smarthq gate harness's fake-GE CA."""
    import os

    if plan.app_id != "smarthq" or os.environ.get("BDH_GATE_TEST_CA") != "1":
        return spec
    env = dict(spec["environment"], SSL_CERT_FILE="/gate-ca/c.pem")
    mounts = list(spec["mounts"]) + [
        {"type": "volume", "source": GATE_TEST_CA_VOLUME, "target": "/gate-ca", "read_only": True}]
    return dict(spec, environment=env, mounts=mounts)
'''
assert text.count(old) == 1, "app_container() moved: re-check the overlay"
src.write_text(text.replace(old, new))
print("patched", src)
