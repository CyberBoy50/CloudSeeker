"""CloudSeeker — cloud homelab security-posture auditor.

Audit only environments you own or have written permission to audit.
Authorized use only.
"""

__version__ = "1.0.0"
__author__ = "CyberBoy50"
__license__ = "Apache-2.0"

from .model import Finding, Report, Severity, Status

__all__ = ["Finding", "Report", "Severity", "Status", "__version__"]
