import json
import logging
import os
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple, Union

import requests
from cryptography.fernet import Fernet

logger = logging.getLogger("zia_diff_studio.auth")

# Attempt to import official zscaler-sdk-python OneAPI and Legacy clients
try:
    from zscaler import ZscalerClient
except ImportError:
    ZscalerClient = None

try:
    from zscaler.oneapi_client import LegacyZIAClient
except ImportError:
    LegacyZIAClient = None

try:
    from zscaler.zia import ZIAClientHelper
except ImportError:
    ZIAClientHelper = None


class EncryptedCredentialStore:
    """
    FIPS-aligned AES-128-CBC + HMAC-SHA256 (Fernet) encrypted SQLite credential store
    modeled after mpreissner/zs-config for persisting Tenant A & Tenant B credentials.
    """

    def __init__(self, db_path: Optional[str] = None, key_path: Optional[str] = None):
        self.db_path = db_path or os.getenv("STUDIO_DB_PATH", "data/credentials.db")
        self.key_path = key_path or os.getenv("STUDIO_KEY_PATH", "data/.master.key")
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        os.makedirs(os.path.dirname(self.key_path), exist_ok=True)
        self.fernet = Fernet(self._load_or_create_key())
        self._init_db()
        self._seed_from_env_if_empty()

    def _load_or_create_key(self) -> bytes:
        env_key = os.getenv("STUDIO_MASTER_KEY", "").strip()
        if env_key:
            return env_key.encode("utf-8")
        if os.path.exists(self.key_path):
            with open(self.key_path, "rb") as f:
                return f.read().strip()
        key = Fernet.generate_key()
        with open(self.key_path, "wb") as f:
            f.write(key)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return key

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tenant_profiles (
                    tenant_slot TEXT PRIMARY KEY,
                    tenant_name TEXT NOT NULL,
                    auth_mode TEXT NOT NULL,
                    encrypted_payload BLOB NOT NULL,
                    updated_at INTEGER NOT NULL
                )
                """
            )
            conn.commit()

    def _seed_from_env_if_empty(self) -> None:
        for slot in ("TENANT_A", "TENANT_B"):
            existing = self.get_tenant_config(slot)
            if existing:
                continue
            auth_mode = os.getenv(f"{slot}_AUTH_MODE", "legacy").strip().lower()
            name = os.getenv(f"{slot}_NAME", f"{slot} ({auth_mode.upper()})").strip()
            payload = {
                "tenant_slot": slot,
                "tenant_name": name,
                "auth_mode": auth_mode,
                "client_id": os.getenv(f"{slot}_CLIENT_ID", "").strip(),
                "client_secret": os.getenv(f"{slot}_CLIENT_SECRET", "").strip(),
                "vanity_domain": os.getenv(f"{slot}_VANITY_DOMAIN", "").strip(),
                "cloud": os.getenv(f"{slot}_CLOUD", "production").strip(),
                "username": os.getenv(f"{slot}_USERNAME", "").strip(),
                "password": os.getenv(f"{slot}_PASSWORD", "").strip(),
                "api_key": os.getenv(f"{slot}_API_KEY", "").strip(),
                "legacy_cloud": os.getenv(f"{slot}_LEGACY_CLOUD", "zscaler").strip(),
                "use_mock_demo": os.getenv(f"{slot}_USE_MOCK_DEMO", "false").lower() == "true",
            }
            self.save_tenant_config(slot, payload)

    def save_tenant_config(self, tenant_slot: str, config: Dict[str, Any]) -> None:
        slot = tenant_slot.upper()
        existing = self.get_tenant_config(slot) or {}
        merged = {**existing, **config}
        # Preserve existing secrets if UI sends masked/empty strings during update
        for secret_key in ("client_secret", "password", "api_key"):
            if not config.get(secret_key) and existing.get(secret_key):
                merged[secret_key] = existing[secret_key]

        raw_bytes = json.dumps(merged).encode("utf-8")
        encrypted = self.fernet.encrypt(raw_bytes)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO tenant_profiles (tenant_slot, tenant_name, auth_mode, encrypted_payload, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_slot) DO UPDATE SET
                    tenant_name=excluded.tenant_name,
                    auth_mode=excluded.auth_mode,
                    encrypted_payload=excluded.encrypted_payload,
                    updated_at=excluded.updated_at
                """,
                (
                    slot,
                    merged.get("tenant_name", slot),
                    merged.get("auth_mode", "legacy"),
                    encrypted,
                    int(time.time()),
                ),
            )
            conn.commit()

    def get_tenant_config(self, tenant_slot: str) -> Optional[Dict[str, Any]]:
        slot = tenant_slot.upper()
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT encrypted_payload FROM tenant_profiles WHERE tenant_slot = ?",
                (slot,),
            ).fetchone()
            if not row:
                return None
            decrypted = self.fernet.decrypt(row[0])
            return json.loads(decrypted.decode("utf-8"))

    def get_sanitized_config(self, tenant_slot: str) -> Dict[str, Any]:
        cfg = self.get_tenant_config(tenant_slot) or {}
        sanitized = dict(cfg)
        for secret_key in ("client_secret", "password", "api_key"):
            val = sanitized.get(secret_key, "")
            sanitized[f"has_{secret_key}"] = bool(val)
            sanitized[secret_key] = "••••••••" if val else ""
        return sanitized


class ZIASessionAdapter:
    """
    Unified ZIA API Adapter supporting:
      1. Zscaler OneAPI (`zscaler-sdk-python` ZscalerClient with OAuth2 clientId/clientSecret/vanityDomain)
      2. Legacy ZIA API (`zscaler-sdk-python` LegacyZIA / direct REST session with ZIA API key obfuscation)
      3. Built-in Offline Demo Mode (so users can test the Web UI before entering live ZIA credentials)
    Includes automatic HTTP 429 exponential backoff and Retry-After compliance.
    """

    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.tenant_name = config.get("tenant_name", "ZIA Tenant")
        self.auth_mode = config.get("auth_mode", "legacy").lower()
        self.use_mock_demo = bool(config.get("use_mock_demo", False))
        self.sdk_client: Any = None
        self.zia_service: Any = None
        self.http_session = requests.Session()
        self.base_api_url: str = ""
        self._authenticated = False

    @staticmethod
    def obfuscate_zia_api_key(api_key: str) -> Tuple[str, int]:
        """
        Standard Zscaler ZIA API Key obfuscation algorithm using millisecond timestamp.
        """
        seed = api_key
        now = int(time.time() * 1000)
        n = str(now)[-6:]
        r = str(int(n) >> 1).zfill(6)
        key_chars = []
        for i in range(len(n)):
            key_chars.append(seed[int(n[i])])
        for j in range(len(r)):
            key_chars.append(seed[int(r[j]) + 2])
        return "".join(key_chars), now

    def connect(self) -> Tuple[bool, str]:
        """
        Initializes either OneAPI or Legacy ZIA session and validates connectivity.
        """
        if self.use_mock_demo:
            self._authenticated = True
            return True, f"Connected to {self.tenant_name} (Offline Demo Sandbox Mode)"

        if self.auth_mode == "oneapi":
            return self._connect_oneapi()
        return self._connect_legacy()

    def _connect_oneapi(self) -> Tuple[bool, str]:
        client_id = self.config.get("client_id", "").strip()
        client_secret = self.config.get("client_secret", "").strip()
        vanity_domain = self.config.get("vanity_domain", "").strip()
        cloud = self.config.get("cloud", "production").strip()

        if not (client_id and client_secret and vanity_domain):
            return False, "Missing OneAPI credentials (clientId, clientSecret, or vanityDomain)."

        if ZscalerClient is not None:
            try:
                user_config = {
                    "clientId": client_id,
                    "clientSecret": client_secret,
                    "vanityDomain": vanity_domain,
                    "cloud": cloud,
                }
                self.sdk_client = ZscalerClient(user_config)
                self.zia_service = getattr(self.sdk_client, "zia", None)
                self._authenticated = True
                return True, f"Authenticated via Zscaler OneAPI ({vanity_domain} / {cloud})"
            except Exception as exc:
                logger.warning("SDK ZscalerClient init fell back to direct OAuth2: %s", exc)

        # Direct OneAPI ZIdentity OAuth2 Token fallback
        token_url = f"https://{vanity_domain}.zslogin.net/oauth2/v1/token"
        resp = self._request_with_backoff(
            "POST",
            token_url,
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
                "audience": "https://api.zscaler.com",
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        if resp.status_code != 200:
            return False, f"OneAPI OAuth2 failed (HTTP {resp.status_code}): {resp.text[:200]}"

        token = resp.json().get("access_token")
        self.http_session.headers.update(
            {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            }
        )
        self.base_api_url = "https://api.zsapi.net/zia/api/v1"
        self._authenticated = True
        return True, f"Authenticated via OneAPI OAuth2 Bearer token ({vanity_domain})"

    def _connect_legacy(self) -> Tuple[bool, str]:
        username = self.config.get("username", "").strip()
        password = self.config.get("password", "").strip()
        api_key = self.config.get("api_key", "").strip()
        legacy_cloud = self.config.get("legacy_cloud", "zscaler").strip()

        if not (username and password and api_key):
            return False, "Missing Legacy ZIA credentials (username, password, or api_key)."

        if len(api_key) < 12:
            return False, "ZIA API Key must be at least 12 characters long for obfuscation."

        # Try official SDK LegacyZIA helper first
        if LegacyZIAClient is not None:
            try:
                self.sdk_client = LegacyZIAClient(
                    {
                        "username": username,
                        "password": password,
                        "api_key": api_key,
                        "cloud": legacy_cloud,
                    }
                )
                self.zia_service = getattr(self.sdk_client, "zia", self.sdk_client)
            except Exception as exc:
                logger.debug("LegacyZIAClient init skipped, using REST session: %s", exc)
        elif ZIAClientHelper is not None:
            try:
                self.zia_service = ZIAClientHelper(
                    username=username,
                    password=password,
                    api_key=api_key,
                    cloud=legacy_cloud,
                )
            except Exception as exc:
                logger.debug("ZIAClientHelper init skipped, using REST session: %s", exc)

        # Always establish direct REST session as well for deterministic endpoints & rate limit control
        cloud_domain = legacy_cloud if "." in legacy_cloud else f"{legacy_cloud}.net"
        self.base_api_url = f"https://zsapi.{cloud_domain}/api/v1"
        obfuscated_key, timestamp = self.obfuscate_zia_api_key(api_key)

        auth_payload = {
            "username": username,
            "password": password,
            "apiKey": obfuscated_key,
            "timestamp": timestamp,
        }
        resp = self._request_with_backoff(
            "POST",
            f"{self.base_api_url}/authenticatedSession",
            json_body=auth_payload,
        )
        if resp.status_code not in (200, 201):
            return (
                False,
                f"Legacy ZIA authentication failed on {cloud_domain} (HTTP {resp.status_code}): {resp.text[:200]}",
            )

        self._authenticated = True
        return True, f"Authenticated via Legacy ZIA Session ({cloud_domain} as {username})"

    def _request_with_backoff(
        self,
        method: str,
        url: str,
        params: Optional[Dict[str, Any]] = None,
        json_body: Optional[Any] = None,
        data: Optional[Any] = None,
        headers: Optional[Dict[str, str]] = None,
        max_retries: int = 5,
    ) -> requests.Response:
        """
        Executes an HTTP request with exponential backoff and strict HTTP 429 Retry-After compliance.
        """
        delay = 1.5
        for attempt in range(1, max_retries + 1):
            resp = self.http_session.request(
                method=method,
                url=url,
                params=params,
                json=json_body,
                data=data,
                headers=headers,
                timeout=30,
            )
            if resp.status_code != 429:
                return resp

            retry_after_header = resp.headers.get("Retry-After")
            wait_seconds = delay
            if retry_after_header:
                try:
                    wait_seconds = float(retry_after_header) + 0.5
                except ValueError:
                    wait_seconds = delay

            logger.warning(
                "ZIA API Rate Limit (HTTP 429) on %s %s. Waiting %.1fs (attempt %d/%d)...",
                method,
                url,
                wait_seconds,
                attempt,
                max_retries,
            )
            time.sleep(wait_seconds)
            delay = min(delay * 2.0, 30.0)

        return resp

    def rest_get(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        url = f"{self.base_api_url}{endpoint}"
        resp = self._request_with_backoff("GET", url, params=params)
        resp.raise_for_status()
        payload = resp.json()
        if isinstance(payload, list):
            return payload
        if isinstance(payload, dict) and "list" in payload:
            return payload["list"]
        return [payload] if isinstance(payload, dict) else []

    def rest_post(self, endpoint: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.base_api_url}{endpoint}"
        resp = self._request_with_backoff("POST", url, json_body=payload)
        resp.raise_for_status()
        return resp.json() if resp.text else {}

    def rest_put(self, endpoint: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = f"{self.base_api_url}{endpoint}"
        resp = self._request_with_backoff("PUT", url, json_body=payload)
        resp.raise_for_status()
        return resp.json() if resp.text else {}

    def rest_delete(self, endpoint: str) -> bool:
        url = f"{self.base_api_url}{endpoint}"
        resp = self._request_with_backoff("DELETE", url)
        resp.raise_for_status()
        return True

    def activate_configuration(self) -> Dict[str, Any]:
        """
        Triggers ZIA Configuration Activation (/status/activate).
        """
        if self.use_mock_demo:
            return {"status": "ACTIVE", "mode": "DEMO_SANDBOX"}

        if self.zia_service and hasattr(self.zia_service, "activate"):
            try:
                activate_mod = getattr(self.zia_service, "activate")
                if hasattr(activate_mod, "activate"):
                    res = activate_mod.activate()
                    return {"status": str(res)}
            except Exception as exc:
                logger.debug("SDK activate fallback to REST: %s", exc)

        return self.rest_post("/status/activate", {})
