# Helper image for the gate harness only: the fake GE (gates/fakege_server.py, which imports smarthq.tests.fakege
# from the mounted checkout) and the test CA (gates/mkcerts.py). Built locally by run_gates.sh; never pushed.
FROM python:3.12
RUN pip install -q "bdh-sdk @ https://github.com/blackdiamondhub/bdh-sdk/releases/download/v0.68.0/bdh_sdk-0.68.0-py3-none-any.whl" \
        gehomesdk==2026.12.0 websockets==15.0.1 aiohttp==3.14.5 beautifulsoup4 yarl cryptography django
LABEL org.blackdiamondhub.gate-test=local-only-never-push
