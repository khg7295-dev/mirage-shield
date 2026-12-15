"""
Zero-Code Drop-in Entrypoint (sitecustomize.py)
===============================================
Place this file alongside `dropin_shield.py` inside a Python virtual environment's
`site-packages` directory or any folder on `PYTHONPATH`. Python automatically
imports `sitecustomize` at startup before executing any target application code.
"""

from dropin_shield import activate_from_env

activate_from_env()
