# Test fixtures

These PEM files only have the right headers. Each body is base64 of the sentence
"HARBOR-PAY TEST FIXTURE ONLY. THIS IS NOT A REAL KEY. REDACTED." repeated.
They will not parse as keys. Tests that need a real key generate one at runtime.
