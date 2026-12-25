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
text = text.replace(old, new)
# Run ownership (reviewer item 5): with BDH_GATE_RUN_ID set (run_gates.sh only), every container, network and
# volume this supervisor creates carries org.blackdiamondhub.gate-run=<run id>, so the harness removes exactly
# what its own run made. Injected at docker-py's API layer, so no template, spec or spec stamp changes
# (specdiff.py checks the running container's labels differ from the template's by this one label only).
text += '''

GATE_RUN_LABEL = "org.blackdiamondhub.gate-run"


def _gate_run_labels():
    """GATE-TEST IMAGE ONLY (never published): label everything this supervisor creates with the run id."""
    import functools
    import inspect
    import os

    run = os.environ.get("BDH_GATE_RUN_ID")
    if not run:
        return
    from docker.api.container import ContainerApiMixin
    from docker.api.network import NetworkApiMixin
    from docker.api.volume import VolumeApiMixin

    for cls, name in ((ContainerApiMixin, "create_container"), (NetworkApiMixin, "create_network"),
                      (VolumeApiMixin, "create_volume")):
        fn = getattr(cls, name)
        if getattr(fn, "_gate_run", False):
            continue
        sig = inspect.signature(fn)

        def wrap(fn=fn, sig=sig):
            @functools.wraps(fn)
            def w(*a, **kw):
                b = sig.bind(*a, **kw)
                labels = b.arguments.get("labels") or {}
                labels = dict.fromkeys(labels, "") if isinstance(labels, (list, tuple)) else dict(labels)
                labels[GATE_RUN_LABEL] = run
                b.arguments["labels"] = labels
                return fn(*b.args, **b.kwargs)
            w._gate_run = True
            return w
        setattr(cls, name, wrap())


_gate_run_labels()
'''
src.write_text(text)
print("patched", src)
