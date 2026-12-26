# Local-only helper for gates/hub_stage.sh (iptables in the app's network namespace). Never pushed.
FROM alpine:3.20
RUN apk add --no-cache iptables
