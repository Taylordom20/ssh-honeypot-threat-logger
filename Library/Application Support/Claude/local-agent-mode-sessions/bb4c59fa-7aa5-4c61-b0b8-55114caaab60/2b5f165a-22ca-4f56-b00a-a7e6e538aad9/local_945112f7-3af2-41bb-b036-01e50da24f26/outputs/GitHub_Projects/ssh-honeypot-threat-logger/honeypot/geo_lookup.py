"""
GeoIP Lookup Module
Performs IP geolocation with caching to minimize API calls.
"""

import json
import logging
import os
import socket
import threading
import time
from typing import Any, Dict, Optional

import requests


class GeoIPLookup:
    """
    IP geolocation lookup with caching support.
    Uses ip-api.com for free geolocation with cached results.
    """

    def __init__(
        self,
        cache_file: str = "cache/geoip.json",
        cache_ttl_hours: int = 24,
        timeout_seconds: int = 5,
    ) -> None:
        """
        Initialize GeoIP lookup.

        Args:
            cache_file: Path to cache file
            cache_ttl_hours: Cache time-to-live in hours
            timeout_seconds: Request timeout in seconds
        """
        self.cache_file = cache_file
        self.cache_ttl = cache_ttl_hours * 3600  # Convert to seconds
        self.timeout = timeout_seconds
        self.logger = logging.getLogger(__name__)
        self.lock = threading.Lock()

        # Create cache directory
        cache_dir = os.path.dirname(cache_file)
        if cache_dir:
            os.makedirs(cache_dir, exist_ok=True)

        # Load existing cache
        self.cache = self._load_cache()

    def _load_cache(self) -> Dict[str, Dict[str, Any]]:
        """
        Load cache from file.

        Returns:
            Cache dictionary
        """
        if not os.path.exists(self.cache_file):
            return {}

        try:
            with open(self.cache_file, "r") as f:
                return json.load(f)
        except Exception as e:
            self.logger.warning(f"Error loading cache: {e}")
            return {}

    def _save_cache(self) -> None:
        """Save cache to file."""
        try:
            with self.lock:
                with open(self.cache_file, "w") as f:
                    json.dump(self.cache, f, indent=2)
        except Exception as e:
            self.logger.error(f"Error saving cache: {e}")

    def _is_cache_valid(self, ip: str) -> bool:
        """
        Check if IP is in cache and cache is still valid.

        Args:
            ip: IP address

        Returns:
            True if cache is valid, False otherwise
        """
        if ip not in self.cache:
            return False

        entry = self.cache[ip]
        timestamp = entry.get("cached_at", 0)
        age = time.time() - timestamp

        return age < self.cache_ttl

    def lookup(self, ip: str) -> Dict[str, Any]:
        """
        Look up geolocation for IP address.

        Args:
            ip: IP address to look up

        Returns:
            Dictionary with geolocation data
        """
        # Check cache first
        if self._is_cache_valid(ip):
            return self._extract_location(self.cache[ip])

        # Skip private/internal IPs
        if self._is_private_ip(ip):
            return self._private_ip_location()

        # Query API
        location = self._query_api(ip)

        # Cache result
        if location:
            with self.lock:
                self.cache[ip] = {
                    **location,
                    "cached_at": time.time(),
                }
                self._save_cache()

        return self._extract_location(location) if location else {}

    @staticmethod
    def _is_private_ip(ip: str) -> bool:
        """
        Check if IP is private/internal.

        Args:
            ip: IP address

        Returns:
            True if private IP, False otherwise
        """
        try:
            ip_obj = socket.inet_aton(ip)
            # Check for private ranges: 10.x, 172.16-31.x, 192.168.x
            if ip.startswith(("10.", "172.", "192.168.", "127.")):
                return True
            return False
        except (socket.error, AttributeError):
            return False

    @staticmethod
    def _private_ip_location() -> Dict[str, Any]:
        """Get placeholder location for private IPs."""
        return {
            "country": "Private Network",
            "city": "Local",
            "geo_latitude": 0.0,
            "geo_longitude": 0.0,
            "isp": "Private",
            "is_private": True,
        }

    def _query_api(self, ip: str) -> Optional[Dict[str, Any]]:
        """
        Query ip-api.com for geolocation.

        Args:
            ip: IP address to look up

        Returns:
            Geolocation data or None on error
        """
        try:
            url = f"http://ip-api.com/json/{ip}"
            params = {
                "fields": "status,country,city,lat,lon,isp,org,as,reverse",
            }

            response = requests.get(
                url,
                params=params,
                timeout=self.timeout,
                allow_redirects=False,
            )

            if response.status_code != 200:
                self.logger.warning(
                    f"API error for {ip}: {response.status_code}"
                )
                return None

            data = response.json()

            if data.get("status") != "success":
                self.logger.debug(f"API returned error for {ip}: {data.get('message')}")
                return None

            return {
                "country": data.get("country", "Unknown"),
                "city": data.get("city", "Unknown"),
                "geo_latitude": float(data.get("lat", 0.0)),
                "geo_longitude": float(data.get("lon", 0.0)),
                "isp": data.get("isp", "Unknown"),
                "org": data.get("org", "Unknown"),
                "as": data.get("as", "Unknown"),
                "reverse_hostname": data.get("reverse", "Unknown"),
            }

        except requests.RequestException as e:
            self.logger.warning(f"Request error looking up {ip}: {e}")
            return None
        except Exception as e:
            self.logger.error(f"Error looking up {ip}: {e}")
            return None

    @staticmethod
    def _extract_location(data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Extract location fields from API response.

        Args:
            data: API response data

        Returns:
            Extracted location dictionary
        """
        if not data:
            return {}

        return {
            "country": data.get("country", "Unknown"),
            "city": data.get("city", "Unknown"),
            "geo_latitude": data.get("geo_latitude", 0.0),
            "geo_longitude": data.get("geo_longitude", 0.0),
            "isp": data.get("isp", "Unknown"),
            "org": data.get("org", "Unknown"),
        }

    def get_cache_stats(self) -> Dict[str, Any]:
        """
        Get cache statistics.

        Returns:
            Dictionary with cache stats
        """
        valid_count = 0
        expired_count = 0

        for ip, entry in self.cache.items():
            if self._is_cache_valid(ip):
                valid_count += 1
            else:
                expired_count += 1

        return {
            "total_entries": len(self.cache),
            "valid_entries": valid_count,
            "expired_entries": expired_count,
            "cache_file_size": os.path.getsize(self.cache_file)
            if os.path.exists(self.cache_file)
            else 0,
        }

    def clear_expired(self) -> int:
        """
        Remove expired entries from cache.

        Returns:
            Number of entries removed
        """
        expired = []

        for ip in list(self.cache.keys()):
            if not self._is_cache_valid(ip):
                expired.append(ip)

        with self.lock:
            for ip in expired:
                del self.cache[ip]
            self._save_cache()

        self.logger.info(f"Cleared {len(expired)} expired cache entries")

        return len(expired)

    def clear_all(self) -> None:
        """Clear entire cache."""
        with self.lock:
            self.cache = {}
            self._save_cache()

        self.logger.info("Cleared entire cache")
