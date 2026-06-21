"""Module discovery via entry_points and directory scanning."""

from __future__ import annotations

import importlib
import logging
from importlib.metadata import entry_points

from agentsploit.modules.base import ScanModule

logger = logging.getLogger(__name__)


def discover_modules() -> list[ScanModule]:
    """Discover all registered scan modules."""
    modules: list[ScanModule] = []
    seen_names: set[str] = set()

    # Entry points registered in pyproject.toml or third-party packages
    try:
        eps = entry_points(group="agentsploit.modules")
        for ep in eps:
            try:
                module_class = ep.load()
                if isinstance(module_class, type) and issubclass(module_class, ScanModule):
                    instance = module_class()
                    if instance.name not in seen_names:
                        modules.append(instance)
                        seen_names.add(instance.name)
            except Exception as e:
                logger.warning("Failed to load module %s: %s", ep.name, e)
    except Exception as e:
        logger.debug("Entry point discovery failed: %s", e)

    # Fallback: import built-in modules directly
    builtin_modules = [
        "agentsploit.modules.mcp_audit",
        "agentsploit.modules.sys_prompt",
        "agentsploit.modules.goal_hijack",
        "agentsploit.modules.data_exfil",
        "agentsploit.modules.tool_abuse",
    ]
    for module_path in builtin_modules:
        try:
            mod = importlib.import_module(module_path)
            for attr_name in dir(mod):
                attr = getattr(mod, attr_name)
                if (
                    isinstance(attr, type)
                    and issubclass(attr, ScanModule)
                    and attr is not ScanModule
                    and attr_name not in seen_names
                ):
                    instance = attr()
                    if instance.name not in seen_names:
                        modules.append(instance)
                        seen_names.add(instance.name)
        except ImportError:
            logger.debug("Built-in module %s not yet implemented", module_path)

    return modules
