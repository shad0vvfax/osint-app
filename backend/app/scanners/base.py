"""Scanner base class + registry.

A Scanner is one unit of OSINT work against one target type ("email",
"username", "phone", ...). Writing a new scanner is: subclass Scanner,
set `name`/`target_type`, implement `run()`, decorate with @register.
"""
from __future__ import annotations

import abc
import asyncio
import logging
from collections import defaultdict
from typing import ClassVar

import httpx

from app.core.config import settings
from app.core.models import Hit, ScanStatus

log = logging.getLogger(__name__)


class Scanner(abc.ABC):
    name: ClassVar[str] = ""
    target_type: ClassVar[str] = ""
    # If a scanner needs an API key we don't have, it's skipped at runtime.
    requires_keys: ClassVar[tuple[str, ...]] = ()
    timeout: ClassVar[float] = 15.0
    # Opt-in: this scanner only runs when the request asks for a deep scan.
    # Use for slow or noisy scanners (e.g. maigret's thousands of sites).
    deep_only: ClassVar[bool] = False

    def is_available(self) -> bool:
        for key in self.requires_keys:
            if not getattr(settings, key, None):
                return False
        return True

    @abc.abstractmethod
    async def run(self, target: str, client: httpx.AsyncClient) -> list[Hit]:
        ...

    async def safe_run(self, target: str, client: httpx.AsyncClient) -> tuple[list[Hit], str | None]:
        if not self.is_available():
            return [], None
        try:
            async with asyncio.timeout(self.timeout):
                hits = await self.run(target, client)
                return hits, None
        except asyncio.TimeoutError:
            log.warning("scanner %s timed out", self.name)
            return [], f"{self.name}: timeout"
        except Exception as e:  # noqa: BLE001 — we want any failure contained
            log.exception("scanner %s failed", self.name)
            return [Hit(
                source=self.name,
                category=self.target_type,
                title=f"{self.name} error",
                status=ScanStatus.ERROR,
                summary=str(e)[:200],
            )], f"{self.name}: {e!s}"


class _Registry:
    def __init__(self) -> None:
        self._by_type: dict[str, list[Scanner]] = defaultdict(list)

    def register(self, scanner_cls: type[Scanner]) -> type[Scanner]:
        if not scanner_cls.target_type or not scanner_cls.name:
            raise ValueError(f"{scanner_cls}: name/target_type required")
        self._by_type[scanner_cls.target_type].append(scanner_cls())
        log.debug("registered %s under %s", scanner_cls.name, scanner_cls.target_type)
        return scanner_cls

    def for_target(self, target_type: str) -> list[Scanner]:
        return list(self._by_type.get(target_type, []))

    def all_types(self) -> list[str]:
        return sorted(self._by_type.keys())


registry = _Registry()


def register(cls: type[Scanner]) -> type[Scanner]:
    """Decorator: `@register` on a Scanner subclass adds it to the registry."""
    return registry.register(cls)
