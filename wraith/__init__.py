"""
WRAITH — Web Reconnaissance, Assessment & Intelligent Threat Hunter.

A self-building, multi-agent security assessment framework.

Agent hierarchy:  Overseer -> Analyst -> Architect -> Attacker -> Workers -> Reporter

Hard rule enforced engine-wide: every packet that touches a target passes a
default-deny ScopeGuard. Active/intrusive testing additionally requires an
*authorized* scope entry (you attest you own or have written permission to test
the target). There is no code path that contacts an out-of-scope host.
"""

__version__ = "1.0.0"
__codename__ = "WRAITH"

BANNER = r"""
 __        ___ ____    _    ___ _____ _   _
 \ \      / / _ \  _ \  / \  |_ _|_   _| | | |
  \ \ /\ / / (_) | |_) |/ _ \  | |  | | | |_| |
   \ V  V / \__, |  _ </ ___ \ | |  | | |  _  |
    \_/\_/    /_/|_| \_\_/   \_\___| |_| |_| |_|
   web reconnaissance · assessment · intelligent threat hunter
"""
