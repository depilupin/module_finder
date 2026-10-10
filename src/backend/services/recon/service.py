from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.services.recon.enumeration import discover_additional_hosts, find_alive_subdomains, enumerate_paths
from utils.logger import get_logger

log = get_logger()

class ReconService(BaseService):
    def initialize(self, config: dict):
        self.config = config

    def execute(self, payload: dict) -> dict:
        mode = payload.get("mode")
        target = payload.get("target")
        alive_file = payload.get("alive_file")
        paths_file = payload.get("paths_file")

        if mode == "1":
            c1 = find_alive_subdomains(target, alive_file, self.config)
            if c1 == 0:
                log.error("No subdomains found. WAF blocked or invalid target?")
                return {"success": False}
            extra_hosts = discover_additional_hosts(target, None, self.config)
            if extra_hosts:
                log.info(f"Discovered {len(extra_hosts)} additional related hosts for: {target}")
            c2 = enumerate_paths(alive_file, paths_file, self.config)
            if c2 == 0:
                log.error("No paths found by Katana. WAF blocked?")
                return {"success": False}
            return {"success": True, "alive_file": alive_file, "paths_file": paths_file}

        elif mode == "2":
            c2 = enumerate_paths(target, paths_file, self.config)
            if c2 == 0:
                log.error("No paths found by Katana.")
                return {"success": False}
            return {"success": True, "alive_file": target, "paths_file": paths_file}

        return {"success": False}

    def cleanup(self):
        pass

ServiceRegistry.register("recon", ReconService)
