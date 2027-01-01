"""Small built-in wordlists for exposure checks and (fallback) content fuzzing.

Deliberately compact and high-signal — these are the paths that leak real
information on a misconfigured app. Point ffuf/gobuster at a full SecLists
wordlist for exhaustive coverage; this is the always-available baseline.
"""
from __future__ import annotations

# Files/dirs that should never be world-readable in production.
SENSITIVE_FILES: list = [
    ".git/HEAD", ".git/config", ".gitignore", ".env", ".env.local", ".env.prod",
    ".env.production", ".env.backup", ".svn/entries", ".hg/", ".DS_Store",
    "composer.json", "composer.lock", "package.json", "package-lock.json",
    "yarn.lock", "Gemfile", "Gemfile.lock", "requirements.txt", "Dockerfile",
    "docker-compose.yml", "web.config", ".htaccess", ".htpasswd",
    "backup.zip", "backup.sql", "backup.tar.gz", "db.sql", "dump.sql",
    "database.sql", "config.php.bak", "config.json", "settings.py",
    "wp-config.php.bak", "id_rsa", ".ssh/id_rsa", "credentials",
    "phpinfo.php", "info.php", "test.php", "server-status", "server-info",
    ".well-known/security.txt", "security.txt",
]

# Common admin / app endpoints worth probing for existence (not brute-forcing).
COMMON_PATHS: list = [
    "admin/", "administrator/", "login/", "signin/", "wp-admin/", "wp-login.php",
    "user/login", "admin/login", "dashboard/", "console/", "manage/",
    "api/", "api/v1/", "api/v2/", "graphql", "graphiql", "swagger-ui/",
    "swagger.json", "openapi.json", "api-docs/", "actuator", "actuator/health",
    "actuator/env", "metrics", "debug/", "phpmyadmin/", "pma/", "adminer.php",
    "robots.txt", "sitemap.xml", "crossdomain.xml", ".well-known/",
    "server-status", "status", "health", "healthz", "version", "config/",
    "backup/", "backups/", "old/", "tmp/", "uploads/", "files/", "static/",
    "test/", "dev/", "staging/", "cgi-bin/", "jenkins/", "grafana/", "kibana/",
]
