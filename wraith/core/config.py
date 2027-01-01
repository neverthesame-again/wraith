"""Engine configuration. YAML is optional; sane defaults apply with no file."""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field

from .models import Intensity

DEFAULT_UA = "WRAITH/1.0 (+security-assessment; authorized-use-only)"


@dataclass
class Config:
    intensity: Intensity = Intensity.SAFE
    rps: float = 4.0                 # global request-per-second ceiling
    concurrency: int = 6             # max parallel workers
    timeout: float = 12.0
    connect_timeout: float = 6.0
    user_agent: str = DEFAULT_UA
    max_crawl_pages: int = 60
    max_crawl_depth: int = 2
    follow_redirects: bool = True
    verify_tls: bool = False         # we inspect bad certs rather than hard-fail
    output_dir: str = "./wraith-out"
    enable_external_tools: bool = True
    max_body_bytes: int = 1_500_000
    extra_headers: dict = field(default_factory=dict)
    # Authenticated scanning. See core.authn.Authenticator for the accepted keys:
    #   mode: none | basic | bearer | header | cookie | form
    #   username/password, token, header/value, cookie,
    #   login_url, user_field, pass_field, extra_fields, success, verify_url, verify_indicator
    auth: dict = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | None = None, **overrides) -> "Config":
        data: dict = {}
        if path and os.path.exists(path):
            try:
                import yaml  # optional dependency
                with open(path, encoding="utf-8") as fh:
                    data = yaml.safe_load(fh) or {}
            except Exception:
                data = {}
        cfg = cls()
        merged = {**data, **{k: v for k, v in overrides.items() if v is not None}}
        for key, value in merged.items():
            if not hasattr(cfg, key):
                continue
            if key == "intensity":
                value = Intensity.parse(value)
            setattr(cfg, key, value)
        return cfg

    def to_dict(self) -> dict:
        d = asdict(self)
        d["intensity"] = self.intensity.name.lower()
        return d
