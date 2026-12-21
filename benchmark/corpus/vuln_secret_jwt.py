# VULN: hardcoded signed JWT committed to source (fake signature).
# A bearer token in code is a credential leak even if short-lived.
SERVICE_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkZha2UgQmVuY2htYXJrIiwiaWF0IjoxNTE2MjM5MDIyfQ.Kx7Qm2Wz9Lp4Rt8Nv3Bs6Yd1Hf5Jc0GaE4UiKx7Qm2"
