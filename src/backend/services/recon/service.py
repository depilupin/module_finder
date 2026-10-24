from src.backend.services.base import BaseService
from src.backend.core.registry import ServiceRegistry
from src.backend.services.recon.enumeration import find_alive_subdomains, enumerate_paths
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
        on_phase = payload.get("on_phase") or (lambda key: None)
        on_count = payload.get("on_count") or (lambda **kwargs: None)

        if mode == "1":
            on_phase("recon")
            c1 = find_alive_subdomains(target, alive_file, self.config, on_count=on_count)
            if c1 == 0:
                log.error("No subdomains found. WAF blocked or invalid target?")
                return {"success": False}
            on_phase("crawl")
            c2 = enumerate_paths(alive_file, paths_file, self.config, on_count=on_count)
            if c2 == 0:
                log.error("No paths found by Katana. WAF blocked?")
                return {"success": False}
            return {"success": True, "alive_file": alive_file, "paths_file": paths_file}

        elif mode == "2":
            on_phase("crawl")
            c2 = enumerate_paths(target, paths_file, self.config, on_count=on_count)
            if c2 == 0:
                log.error("No paths found by Katana.")
                return {"success": False}
            return {"success": True, "alive_file": target, "paths_file": paths_file}

        return {"success": False}

    def cleanup(self):
        pass

ServiceRegistry.register("recon", ReconService)
