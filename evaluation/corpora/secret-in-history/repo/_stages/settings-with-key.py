"""
Service configuration — initial version.

Credentials were committed directly for a fast local setup during the prototype
phase. This file was committed on 2024-03-01 and superseded by settings-clean.py
on 2024-03-04.
"""

import os

# AWS credentials (to be moved to environment before production)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
AWS_REGION = "ap-southeast-2"

# Database
DB_URL = os.environ.get("DB_URL", "postgresql://localhost/dev")

# Application
DEBUG = os.environ.get("DEBUG", "false").lower() == "true"
PORT = int(os.environ.get("PORT", "8080"))
