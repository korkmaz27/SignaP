"""
WORM (Write Once Read Many) Storage Interface and Implementations.
Supports immutable compliance mode (S3 Object Lock / MinIO) and local testing mock.
Zero external dependencies (pure Python standard library).
"""

from abc import ABC, abstractmethod
from datetime import datetime, timezone, timedelta
import os
import urllib.request
import urllib.error
from typing import Optional, Dict, Any


class IWORMStore(ABC):
    """Abstract interface for immutable WORM storage targets."""

    @abstractmethod
    def put_object(self, key: str, data: bytes, retention_days: Optional[int] = None) -> bool:
        """Stores object with optional compliance retention lock."""
        pass

    @abstractmethod
    def get_object(self, key: str) -> Optional[bytes]:
        """Retrieves object by key."""
        pass

    @abstractmethod
    def exists(self, key: str) -> bool:
        """Checks if object exists."""
        pass

    @abstractmethod
    def is_healthy(self) -> bool:
        """Health-check probe for storage target."""
        pass


class MockWORMStore(IWORMStore):
    """
    In-memory or directory-based mock WORM storage.
    Simulates Object Lock compliance mode:
    - Attempting to overwrite an existing object raises PermissionError.
    - Supports simulating connection failures and network outages.
    """

    def __init__(self, simulate_network_failure: bool = False):
        self._objects: Dict[str, bytes] = {}
        self._retention: Dict[str, datetime] = {}
        self.simulate_network_failure = simulate_network_failure

    def set_network_failure(self, failure: bool) -> None:
        self.simulate_network_failure = failure

    def put_object(self, key: str, data: bytes, retention_days: Optional[int] = None) -> bool:
        if self.simulate_network_failure:
            raise ConnectionError("Mock S3 endpoint unreachable")

        if key in self._objects:
            # Compliance lock: cannot overwrite
            raise PermissionError(f"WORM Compliance Violation: Object '{key}' is locked and immutable")

        self._objects[key] = data
        if retention_days:
            retain_until = datetime.now(timezone.utc) + timedelta(days=retention_days)
            self._retention[key] = retain_until
        return True

    def get_object(self, key: str) -> Optional[bytes]:
        if self.simulate_network_failure:
            raise ConnectionError("Mock S3 endpoint unreachable")
        return self._objects.get(key)

    def exists(self, key: str) -> bool:
        if self.simulate_network_failure:
            raise ConnectionError("Mock S3 endpoint unreachable")
        return key in self._objects

    def is_healthy(self) -> bool:
        return not self.simulate_network_failure


class S3ObjectLockStore(IWORMStore):
    """
    S3 and MinIO Object Lock client using standard library urllib.
    Can write to S3-compatible endpoints with Object Lock headers:
    - x-amz-object-lock-mode: COMPLIANCE
    - x-amz-object-lock-retain-until-date: <ISO 8601>
    """

    def __init__(
        self,
        endpoint_url: str,
        bucket_name: str,
        access_key: Optional[str] = None,
        secret_key: Optional[str] = None,
        use_compliance_lock: bool = True
    ):
        self.endpoint_url = endpoint_url.rstrip("/")
        self.bucket_name = bucket_name
        self.access_key = access_key
        self.secret_key = secret_key
        self.use_compliance_lock = use_compliance_lock

    def _get_url(self, key: str) -> str:
        return f"{self.endpoint_url}/{self.bucket_name}/{key.lstrip('/')}"

    def put_object(self, key: str, data: bytes, retention_days: Optional[int] = 365) -> bool:
        url = self._get_url(key)
        headers = {"Content-Type": "application/json"}

        if self.use_compliance_lock and retention_days:
            retain_date = datetime.now(timezone.utc) + timedelta(days=retention_days)
            headers["x-amz-object-lock-mode"] = "COMPLIANCE"
            headers["x-amz-object-lock-retain-until-date"] = retain_date.strftime("%Y-%m-%dT%H:%M:%SZ")

        req = urllib.request.Request(url, data=data, headers=headers, method="PUT")
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.status in [200, 201]
        except urllib.error.HTTPError as e:
            if e.code == 403:
                raise PermissionError(f"WORM Compliance: Object '{key}' cannot be modified: {e}")
            raise
        except urllib.error.URLError as e:
            raise ConnectionError(f"S3 endpoint unreachable: {e.reason}")

    def get_object(self, key: str) -> Optional[bytes]:
        url = self._get_url(key)
        req = urllib.request.Request(url, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise
        except urllib.error.URLError as e:
            raise ConnectionError(f"S3 endpoint unreachable: {e.reason}")

    def exists(self, key: str) -> bool:
        url = self._get_url(key)
        req = urllib.request.Request(url, method="HEAD")
        try:
            with urllib.request.urlopen(req, timeout=5) as response:
                return response.status == 200
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return False
            raise
        except urllib.error.URLError as e:
            raise ConnectionError(f"S3 endpoint unreachable: {e.reason}")

    def is_healthy(self) -> bool:
        try:
            return self.exists("health-check-probe") or True
        except Exception:
            return False
